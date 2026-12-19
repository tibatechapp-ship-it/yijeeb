const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const { stmts } = require("./db");
const metrics = require("./metrics");
const { deriveAddress, isValidP256PublicKey } = require("./address");
const mfaGuard = require("./mfa-guard"); // جولة 2026-12 (R2-ث3): حصر محاولات 2FA لكل حساب
const aw = require("./aw"); // hardening-r2 م3: كل معالج async يُغلّف — الرفض يذهب إلى errorHandler لا يعلّق الطلب

const router = express.Router();

const JWT_SECRET = process.env.JWT_SECRET || "dev-only-insecure-change-me";
// YJ-11 (ADR-008): توكن وصول قصير (15 دقيقة افتراضيًا) — النافذة المكشوفة عند
// سرقة رمز وصول تُقاس بالدقائق لا بالأيام، والاستمرارية تُدار برمز تحديث دوّار.
// الرموز القديمة (30 يومًا) الصادرة قبل الجولة تبقى صالحة حتى انتهائها الطبيعي
// (تحقق HS256 نفسه) — ترحيل رحيم بلا إجبار خروج جماعي.
const ACCESS_TOKEN_TTL = (() => {
  const v = String(process.env.ACCESS_TOKEN_TTL || "15m").trim();
  return /^\d+(s|m|h|d)$/.test(v) ? v : "15m";
})();
// رمز التحديث: عائلة لكل دخول، مهلة مطلقة 30 يومًا (الدوران لا يمددها)،
// وسماحية سباق قصيرة تمنع تدمير تبويبين متبادلين يشاركان نفس التخزين.
const REFRESH_TTL_MS = (() => {
  const n = Number(process.env.REFRESH_TTL_MS);
  return Number.isFinite(n) && n >= 60_000 && n <= 90 * 24 * 3600_000 ? n : 30 * 24 * 3600_000;
})();
const REFRESH_GRACE_MS = (() => {
  const n = Number(process.env.REFRESH_GRACE_MS);
  return Number.isFinite(n) && n >= 0 && n <= 30_000 ? n : 5_000;
})();
const REFRESH_RAW_RE = /^[A-Za-z0-9_-]{20,200}$/;

// W3 (مراجعة Gemini + FE-002): رمز التحديث للجلسة الحقيقية في كوكي HttpOnly —
// سكربت الصفحة لا يقرأه أبدًا، فأثر أي XSS ينحصر برمز وصول قصير العمر (15 دقيقة).
// الجلسة المخادعة (ADR-008) ترسل رأس X-Yijeeb-Scope: decoy فلا تلمس الكوكي إطلاقًا
// (لا تصادم بين الجلستين على نفس الأصل)، والخادم يفضل رمز الجسم عند وجوده.
const REFRESH_COOKIE = "yijeeb_r";
function isSecureReq(req) {
  return !!req.secure || String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim() === "https";
}
function setRefreshCookie(req, res, token) {
  if (String(req.headers["x-yijeeb-scope"] || "").toLowerCase() === "decoy") return;
  res.cookie(REFRESH_COOKIE, String(token), {
    httpOnly: true,
    secure: isSecureReq(req),
    sameSite: "strict",
    path: "/api/auth",
    maxAge: REFRESH_TTL_MS,
  });
}
function clearRefreshCookie(res) {
  // هوية الكوكي (الاسم+المسار) تكفي للحذف — آمن فوق http وhttps معًا
  res.clearCookie(REFRESH_COOKIE, { httpOnly: true, sameSite: "strict", path: "/api/auth" });
}
function readCookie(req, name) {
  const h = req.headers.cookie;
  if (!h) return null;
  for (const part of String(h).split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) {
      try { return decodeURIComponent(part.slice(i + 1).trim()); } catch { return null; }
    }
  }
  return null;
}

if (!process.env.JWT_SECRET) {
  if (process.env.NODE_ENV === "production") {
    console.error("FATAL: JWT_SECRET must be set in production");
    process.exit(1);
  }
  // إصلاح N-05 (مراجعة v2.0): تحذير صارخ دائمًا عند سر التطوير الثابت — هذا الوضع للاختبار المحلي فقط
  console.error("⚠ تحذير أمني: JWT_SECRET غير مضبوط — يعمل الخادم بسر تطوير ثابت معروف. ممنوع في أي نشر عام!");
}

// ADR-012: تدوير سر التوقيع بلا مطاردة الجلسات — نمط السرّين (dual-secret).
// عند التدوير: JWT_SECRET يصير السر الجديد وتنقل القديمة إلى JWT_SECRET_PREVIOUS؛
// الرموز الموقعة بالسابق تُقبل خلال نافذة سماح (JWT_PREVIOUS_TTL، افتراضي 72 ساعة
// من إقلاع الخادم، سقف 30 يومًا) ثم تُرفض، فيُحذف المتغير السابق في النشر التالي.
// kid مشتق SHA-256 من السر ذاته (8 محارف base64url) — الترويسة لا تكشف أي سر،
// والرموز القديمة بلا kid (ما قبل التدوير) تُجرَّب بالسرين بالترتيب.
const JWT_SECRET_PREVIOUS = String(process.env.JWT_SECRET_PREVIOUS || "");
const JWT_PREVIOUS_TTL_MS = (() => {
  const m = /^(\d+)(s|m|h|d)$/.exec(String(process.env.JWT_PREVIOUS_TTL || "72h").trim());
  const mult = m ? { s: 1e3, m: 6e4, h: 36e5, d: 864e5 }[m[2]] : 0;
  return Math.min(mult ? Number(m[1]) * mult : 72 * 36e5, 30 * 864e5);
})();
const kidOf = (s) => crypto.createHash("sha256").update(String(s)).digest("base64url").slice(0, 8);
const KID_CURRENT = kidOf(JWT_SECRET);
const KID_PREVIOUS = JWT_SECRET_PREVIOUS && JWT_SECRET_PREVIOUS !== JWT_SECRET ? kidOf(JWT_SECRET_PREVIOUS) : null;
const PREVIOUS_UNTIL = Date.now() + JWT_PREVIOUS_TTL_MS;
const previousActive = () => Boolean(KID_PREVIOUS) && Date.now() < PREVIOUS_UNTIL;
if (KID_PREVIOUS) console.log(`[auth] نافذة تدوير سر التوقيع نشطة حتى ${new Date(PREVIOUS_UNTIL).toISOString()} (kid=${KID_PREVIOUS})`);

const USERNAME_RE = /^[a-zA-Z0-9_]{3,24}$/;

// TYB-12: مقارنة وهمية عند غياب الحساب — توحيد زمن الاستجابة بين «مستخدم غير موجود»
// و«كلمة مرور خاطئة» يمنع تعداد أسماء المستخدمين عبر قياس التوقيت (المقارنة غالبة بنفس التكلفة)
// YJ-14: التكلفة 12 = نفس تكلفة التجزئة الفعلية حتى يبقى التوقيت موحدًا
const DUMMY_HASH = bcrypt.hashSync("yijeeb-timing-equalizer:" + crypto.randomBytes(24).toString("base64"), 12);

/* KWAEN-4 (BK-003 2026-12-20): مقارنة كلمة مرور موحدة التوقيت.
   حسابات جوجل الصرفة تخزن password_hash="" (بلا كلمة مرور محلية) — مقارنة bcryptjs
   على قيمة فارغة ترمي استثناءً (500) وتكشف نوع الحساب بالزمن. الموحد: بلا هاش فعلي
   ($2…) يجري نفس مقارنة DUMMY بكلفة كاملة ثم يفشل. */
async function comparePassword(password, hash) {
  if (typeof hash === "string" && hash.startsWith("$2")) {
    return bcrypt.compare(password, hash);
  }
  await bcrypt.compare(password, DUMMY_HASH);
  return false;
}

/* ================== Base32 / TOTP (بدون اعتماديات) ================== */
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32Encode(buf) {
  let bits = 0, val = 0, out = "";
  for (const b of buf) {
    val = (val << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}
function base32Decode(str) {
  const s = String(str || "").replace(/=+$/, "").toUpperCase().replace(/\s/g, "");
  let bits = 0, val = 0; const out = [];
  for (const c of s) {
    const idx = B32.indexOf(c);
    if (idx < 0) throw new Error("bad base32");
    val = (val << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function hotp(secret, counter) {
  const key = base32Decode(secret);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac("sha1", key).update(buf).digest();
  const off = h[h.length - 1] & 0x0f;
  return String((h.readUInt32BE(off) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}
// KWAEN-4 (TEST-001): النواة النقية بعدّاد صريح — قابلة للاختبار بعدّادات ثابتة
// بلا ساعة حائط (عقد tests/totp-window.test.js). verifyTotp غلاف زمني فوقها.
function verifyTotpAt(secret, code, counter, window = 1) {
  // P0 (مراجعة 2026-12-20): رفض أي مدخل ليس 6 أرقام بالضبط — padEnd كان يحوّل "123" إلى "123000"
  const given = String(code || "").replace(/\s/g, "");
  if (!/^\d{6}$/.test(given)) return false;
  const gb = Buffer.from(given);
  for (let i = -window; i <= window; i++) {
    const eb = Buffer.from(hotp(secret, counter + i));
    if (eb.length === gb.length && crypto.timingSafeEqual(eb, gb)) return true;
  }
  return false;
}
function verifyTotp(secret, code, window = 1) {
  return verifyTotpAt(secret, code, Math.floor(Date.now() / 30000), window);
}
// W3 (مراجعة Gemini): نسخة تُعيد الخطوة المطابقة (عداد 30ث) بدل منطق —
// تُمكّن من منع إعادة استخدام الرمز نفسه خلال نافذته (verifySecondFactor)
function verifyTotpStep(secret, code, window = 1) {
  const given = String(code || "").replace(/\s/g, "");
  if (!/^\d{6}$/.test(given)) return null;
  const c = Math.floor(Date.now() / 30000);
  const gb = Buffer.from(given);
  for (let i = -window; i <= window; i++) {
    const eb = Buffer.from(hotp(secret, c + i));
    if (eb.length === gb.length && crypto.timingSafeEqual(eb, gb)) return c + i;
  }
  return null;
}
// للمحاكاة في الاختبارات فقط — لا يُستدعى في مسار الإنتاج
function generateTotpCode(secret, offset = 0) {
  return hotp(secret, Math.floor(Date.now() / 30000) + offset);
}
function hashCode(code) {
  return crypto.createHash("sha256").update(String(code || "").trim()).digest("hex");
}
function generateRecoveryCodes(count = 8) {
  return Array.from({ length: count }, () => crypto.randomBytes(10).toString("base64url"));
}
function verifySecondFactor(row, code) {
  if (!code) return false;
  if (row.totp_secret) {
    const step = verifyTotpStep(row.totp_secret, code);
    if (step != null) {
      // W3 (RFC 6238 §5.2): منع إعادة استخدام رمز TOTP — الخطوة نفسها أو أقدم مرفوضة.
      // نافذة ±1 تبقى للانحراف الساعي، لكن الرمز المقبول لا يُقبل ثانيةً أبدًا،
      // والرمز الأقدم من آخر خطوة مقبولة يُرفض حتى لو كان داخل النافذة الزمنية.
      if (row.totp_last_step != null && step <= row.totp_last_step) return false;
      stmts.updateTotpLastStep.run(step, row.id);
      return true;
    }
  }
  const h = hashCode(code);
  const rec = stmts.getRecoveryCode.get(row.id, h);
  if (rec) { stmts.useRecoveryCode.run(Date.now(), row.id, h); return true; }
  return false;
}

/* ================== هوية عامة آمنة ================== */
function publicUser(row) {
  return {
    id: row.id, username: row.username, locale: row.locale,
    public_key: row.public_key, address: row.address, created_at: row.created_at,
    token_version: row.token_version || 0,
    totp_enabled: !!row.totp_enabled,
    // G-1: حالة الربط بجوجل — بلا أسماء حساسة، البريد يظهر لصاحبه فقط في واجهته
    google_linked: !!row.google_sub,
    google_email: row.google_email || null,
  };
}

/* ================== رموز وجلسات ================== */
function createSession(userId, req, deviceId = null) {
  const id = crypto.randomUUID();
  const now = Date.now();
  stmts.insertSession.run(id, userId, now, now, String(req.get("user-agent") || "").slice(0, 300), String(req.ip || ""), deviceId);
  if (deviceId) logDeviceEvent(userId, deviceId, "login"); // F5-ت24
  return id;
}

/* ================== الأجهزة (WS-3.2) ================== */
const DEVICE_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
// مفتاح عام للجهاز (WS-3.2b): base64 قياسي بطول معقول — يُرفض الصامت إن كان تالفًا
const DEVICE_PK_RE = /^[A-Za-z0-9+/=]+$/;
// F5-ت24: سجل أحداث الجهاز — أحداث تشغيلية بلا محتوى رسائل، تُعرض في لوحة الأمان
function logDeviceEvent(userId, deviceId, event) {
  try { stmts.insertDeviceEvent.run(userId, deviceId || null, event, Date.now()); } catch { /* السجل تحسين — فشله لا يمنع المسار */ }
}
function validDevicePublicKey(pk) {
  return typeof pk === "string" && pk.length >= 80 && pk.length <= 400 && DEVICE_PK_RE.test(pk);
}
// سقف الأجهزة النشطة لكل مستخدم — معرّف الجهاز تحكم عميل، وبدون سقف ينمو الجدول
// بلا حدود. تجاوز السقف يُبطّل الأقدم استخدامًا (نفس دلالات الفصل: جلساته ومفاتيحه تُحذف).
const DEVICE_LIMIT = Math.min(Math.max(Number(process.env.DEVICE_LIMIT) || 20, 5), 100);
function evictOldestDeviceIfFull(userId, now) {
  try {
    if (stmts.countActiveDevices.get(userId).c < DEVICE_LIMIT) return;
    const oldest = stmts.oldestActiveDeviceId.get(userId);
    if (!oldest) return;
    stmts.revokeDevice.run(now, oldest.id, userId);
    stmts.deleteSessionsForDevice.run(userId, oldest.id);
    stmts.deleteRefreshTokensForDevice.run(userId, oldest.id); // YJ-11: الإزاحة تلغي عائلات الجهاز المُزاح
    stmts.deleteDeviceKeyWrap.run(userId, oldest.id);
    sessionsRevoked(userId, { deviceId: oldest.id }); // v4-ع1: فصل مقابس الجهاز المُزاح الحية
    logDeviceEvent(userId, oldest.id, "revoked"); // إزاحة تلقائية بحد السقف
    metrics.inc("device_revocations");
  } catch { /* السقف تحسين سلامة — فشله لا يمنع التسجيل */ }
}
// يُسجّل جهاز العميل عند التسجيل/الدخول ويُعيده إن كان صالحًا ونشطًا، وإلا null.
// جهاز مُبطل لا يُعاد إحياؤه — حتى بإعادة الدخول من نفس المعرف.
function resolveDevice(userId, body) {
  const d = body && body.device;
  if (!d || typeof d !== "object") return null;
  if (typeof d.id !== "string" || !DEVICE_ID_RE.test(d.id)) return null;
  const name = typeof d.name === "string" ? d.name.slice(0, 80) : "";
  const platform = typeof d.platform === "string" ? d.platform.slice(0, 40) : "";
  const publicKey = validDevicePublicKey(d.public_key) ? d.public_key : null;
  const now = Date.now();
  const existing = stmts.getDeviceForUser.get(d.id, userId);
  if (existing) {
    if (existing.revoked_at) return null;
    stmts.touchDevice.run(name, platform, publicKey, now, d.id, userId);
    return d.id;
  }
  evictOldestDeviceIfFull(userId, now);
  stmts.insertDevice.run(d.id, userId, name, platform, publicKey, now, now);
  logDeviceEvent(userId, d.id, "registered"); // F5-ت24
  metrics.inc("devices_registered");
  return d.id;
}
function signToken(user, jti = null) {
  // إصلاح H-05: الرمز مختوم بإصدار token_version — رفع الإصدار يقتل كل الجلسات القديمة فورًا
  // إضافة jti (P0-2): كل دخول جلسة قابلة للإبطال على حدة
  const payload = { sub: user.id, username: user.username, tv: user.token_version || 0 };
  if (jti) payload.jti = jti;
  // ADR-012: الترويسة تحمل kid للسّر الحالي — يوجه التحقق ويجعل التدوير حتميًا
  return jwt.sign(payload, JWT_SECRET, { expiresIn: ACCESS_TOKEN_TTL, keyid: KID_CURRENT });
}
function verifyWithRotation(token) {
  // ADR-012: kid في الترويسة يحدد السر المرشح — الحالي، أو السابق خلال نافذته؛
  // الرموز بلا kid تُجرَّب بالسرين بالترتيب، وkid سابق منتهي النافذة يبقي مرشحًا
  // وحيدًا (الحالي) يفشل تحققه فيُرفض الرمز القديم فورًا. قائمة الخوارزميات
  // صريحة دائمًا (R2-ث2 / RFC 8725 §3.1) — لا تغيير على العقد الأمني القائم.
  let kid = null;
  try {
    const d = jwt.decode(token, { complete: true });
    kid = (d && d.header && d.header.kid) || null;
  } catch { kid = null; }
  const candidates = [];
  if (kid === KID_CURRENT) candidates.push(JWT_SECRET);
  else if (kid != null && kid === KID_PREVIOUS) { if (previousActive()) candidates.push(JWT_SECRET_PREVIOUS); }
  else { candidates.push(JWT_SECRET); if (previousActive()) candidates.push(JWT_SECRET_PREVIOUS); }
  let last;
  for (const s of candidates) { try { return jwt.verify(token, s, { algorithms: ["HS256"] }); } catch (e) { last = e; } }
  throw last || new Error("no verification candidates");
}
function verifyToken(token) {
  // جولة 2026-12 (R2-ث2): قائمة خوارزميات صريحة (RFC 8725 §3.1) — توقيعنا HS256 دائمًا،
  // فلا تُقبل رموز بـ alg=none أو RS256 مزيّفة حتى لو ألفت المكتبة بأمانة
  try { return verifyWithRotation(token); } catch { return null; }
}
// YJ-11: تمييز «انتهى الصلاحية» من «مرفوض» — العميل يُجدد بصمت على الأول فقط
function verifyAccessToken(token) {
  try { return { p: verifyWithRotation(token) }; }
  catch (e) { return { p: null, expired: !!(e && e.name === "TokenExpiredError") }; }
}

/* ================== رموز التحديث (YJ-11 / ADR-008) ================== */
// الرمز الخام عشوائي 256 بت يُعاد للعميل مرة واحدة — الخادم يخزن التجزئة حصرًا
// (تسريب القاعدة لا يسلّم رموزًا صالحة)، كما فعلنا مع رموز الاسترداد.
function hashToken(raw) { return crypto.createHash("sha256").update(String(raw)).digest("hex"); }
function issueRefreshToken(userId, jti, tv, opts = {}) {
  const raw = crypto.randomBytes(32).toString("base64url");
  const now = Date.now();
  stmts.insertRefreshToken.run(
    hashToken(raw), userId, opts.familyId || crypto.randomUUID(), jti,
    tv || 0, opts.deviceId || null, now, opts.expiresAt || now + REFRESH_TTL_MS
  );
  return raw;
}
// إصدار الزوج كاملًا (وصول + تحديث) لكل مواقع الدخول: تسجيل/دخول/جوجل —
// عائلة واحدة لكل جلسة، والرمز الخام يخرج من الخادم مرة واحدة فقط.
function issueSessionTokens(user, jti, deviceId = null) {
  const refresh = issueRefreshToken(user.id, jti, user.token_version, { deviceId });
  return { token: signToken(user, jti), refresh };
}
// الجلسات القديمة (قبل إضافة jti) تبقى صالحة حتى انتهاء صلاحيتها أو رفع token_version
function sessionValid(p, user) {
  if (!p || !p.jti) return true;
  const s = stmts.getSession.get(p.jti);
  if (!s || s.user_id !== user.id || s.revoked_at) return false;
  // تحديث آخر نشاط بمعدل مخفّض (لا كتابة مع كل طلب) — وآخر ظهور للجهاز معه (F5-ت24)
  if (!s.last_seen_at || Date.now() - s.last_seen_at > 300000) {
    stmts.touchSession.run(Date.now(), p.jti);
    if (s.device_id) stmts.touchDeviceSeen.run(Date.now(), s.device_id, user.id);
  }
  return true;
}
function authRequired(req, res, next) {
  const h = req.headers.authorization || "";
  const t = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!t) { metrics.inc("auth_failures"); return res.status(401).json({ error: "unauthorized" }); }
  // YJ-11: انتهاء الصلاحية يُميّز بcode — العميل يُجدد بصمت مرّة واحدة ويعيد الطلب
  const { p, expired } = verifyAccessToken(t);
  if (!p) { metrics.inc("auth_failures"); return res.status(401).json(expired ? { error: "unauthorized", code: "token_expired" } : { error: "unauthorized" }); }
  const user = stmts.findUserById.get(p.sub);
  if (!user) { metrics.inc("auth_failures"); return res.status(401).json({ error: "unauthorized" }); }
  // إصلاح H-05: رمز بإصدار أقدم من الحالي (بعد تغيير كلمة المرور) مرفوض
  if ((p.tv || 0) !== (user.token_version || 0)) { metrics.inc("auth_failures"); return res.status(401).json({ error: "unauthorized" }); }
  if (!sessionValid(p, user)) { metrics.inc("auth_failures"); return res.status(401).json({ error: "unauthorized" }); }
  req.user = user;
  req.auth = p;
  next();
}

/* ================== تسجيل ودخول ================== */
// WS-X: bcrypt يقص بصمت بعد 72 بايت — والحدّ يجب أن يكون بالبايتات لا بالأحرف
// (الحرف العربي 2–4 بايت). والحد الأدنى 8 (كان 6).
const LOCALES = new Set(["ar", "en", "fr"]);
function validPassword(p) {
  if (typeof p !== "string") return false;
  // حد أدنى 8 أحرف + سقف 72 بايت (bcrypt يقص بعد 72 بايت بصمت — والحرف العربي 2–4 بايت)
  return p.length >= 8 && Buffer.byteLength(p, "utf8") <= 72;
}

router.post("/register", aw(async (req, res) => {
  const { username, password, publicKey, locale } = req.body || {};
  if (typeof username !== "string" || typeof password !== "string") {
    return res.status(400).json({ error: "invalid payload" });
  }
  const u = username.trim();
  if (!USERNAME_RE.test(u)) return res.status(400).json({ error: "bad username" });
  if (!validPassword(password)) return res.status(400).json({ error: "bad password" });
  if (typeof publicKey !== "string" || publicKey.length < 80) return res.status(400).json({ error: "public key required" });
  // درس التحقق المستقل: المفتاح يجب أن يكون نقطة P-256 على المنحنى — لا هوية عشوائية
  if (!isValidP256PublicKey(publicKey)) return res.status(400).json({ error: "invalid public key" });
  const loc = LOCALES.has(locale) ? locale : "ar";

  if (stmts.findUserByUsername.get(u)) return res.status(409).json({ error: "username taken" });

  // التقنية 2: العنوان يُشتق من المفتاح العام على الخادم — لا يُرسله العميل أبدًا (ضد الانتحال)
  let address;
  try { address = deriveAddress(publicKey); } catch { return res.status(400).json({ error: "invalid public key" }); }
  if (stmts.findUserByAddress.get(address)) return res.status(409).json({ error: "public key already registered" });

  const hash = await bcrypt.hash(password, 12); // YJ-14: كلفة 12 (كانت 10)
  let info;
  try {
    info = stmts.insertUser.run(u, hash, publicKey, address, loc, Date.now());
  } catch (e) {
    return res.status(409).json({ error: "username taken" });
  }
  const user = stmts.findUserById.get(info.lastInsertRowid);
  const deviceId = resolveDevice(user.id, req.body);
  const jti = createSession(user.id, req, deviceId);
  const issued = issueSessionTokens(user, jti, deviceId);
  setRefreshCookie(req, res, issued.refresh);
  res.json({ ...issued, user: publicUser(user) });
}));

router.post("/login", aw(async (req, res) => {
  const { username, password, code } = req.body || {};
  if (typeof username !== "string" || typeof password !== "string") {
    return res.status(400).json({ error: "invalid payload" });
  }
  const row = stmts.findUserByUsername.get(username.trim());
  // TYB-12: المسار بلا حساب يجري نفس مقارنة bcrypt قبل الرفض — زمن الاستجابة موحد فلا تعداد بالتوقيت
  // KWAEN-4 (BK-003): حسابات جوجل الصرفة بلا هاش محلي («») — نفس مسار DUMMY توحيدًا للزمن
  let ok = false;
  if (row && row.password_hash) ok = await comparePassword(password, row.password_hash);
  else await bcrypt.compare(password, DUMMY_HASH);
  if (!ok) return res.status(401).json({ error: "wrong credentials" });
  // إصلاح H-05 (تكميل): كائن المستخدم يجب أن يحمل token_version — كان تسجيل الدخول
  // يصدر رمزًا بـ tv=0 بعد أي رفع للإصدار فيفشل الدخول التالي
  const user = publicUser(row);
  if (row.totp_enabled) {
    if (!code) return res.json({ totp_required: true, user });
    // جولة 2026-12 (R2-ث3): حصر محاولات 2FA لكل حساب — حد IP الوحيد لا يمنع التخمين الموزع
    if (!mfaGuard.allowed(row.id)) return res.status(429).json({ error: "too many 2fa attempts" });
    if (!verifySecondFactor(row, code)) {
      mfaGuard.recordFail(row.id);
      return res.status(401).json({ error: "invalid 2fa code" });
    }
    mfaGuard.reset(row.id);
  }
  const deviceId = resolveDevice(row.id, req.body);
  const jti = createSession(row.id, req, deviceId);
  // YJ-11: الزوج كاملًا — وصول قصير + تحديث دوّار بنفس جلستِ الـjti
  const issued = issueSessionTokens(user, jti, deviceId);
  setRefreshCookie(req, res, issued.refresh);
  res.json({ ...issued, user });
}));

/* ================== تحديث الجلسة (YJ-11 / ADR-008) ==================
   الرمز الخام يُستخدم مرة واحدة: كل تحديث ناجح يدوّر الرمز (القديم يُعلّم
   used_at وجديد يخرج بنفس العائلة والمهلة المطلقة). عودة رمز مدوّر بعد
   سماحية السباق = إساءة ⇒ إبطال العائلة كلها وجلستها — هذا هو كشف
   إعادة الاستخدام الذي يجعل سرقة رمز تحديث مكشوفة ذاتيًا بدل صامتة. */
router.post("/refresh", aw(async (req, res) => {
  // W3: الجسم أولاً (الجلسة المخادعة + العملاء القدامى) — وإلا فالكوكي HttpOnly
  // (الجلسة الحقيقية بعد إعادة تحميل الصفحة حيث رمز الوصول فقط في الذاكرة)
  const bodyRaw = String((req.body || {}).refresh || "");
  const raw = REFRESH_RAW_RE.test(bodyRaw) ? bodyRaw : String(readCookie(req, REFRESH_COOKIE) || "");
  if (!REFRESH_RAW_RE.test(raw)) { metrics.inc("refresh_rejects"); return res.status(401).json({ error: "unauthorized" }); }
  const now = Date.now();
  stmts.sweepRefreshTokens.run(now); // إبقاء الجدول محدودًا (مهلة مطلقة تُميت الصفوف)
  let row = stmts.getRefreshToken.get(hashToken(raw));
  if (!row) { metrics.inc("refresh_rejects"); return res.status(401).json({ error: "unauthorized" }); }
  if (row.revoked_at) { metrics.inc("refresh_rejects"); return res.status(401).json({ error: "unauthorized" }); }
  // الحجز الذري للدوران: طلب واحد يفوز بتعليم used_at — الخاسر يعيد القراءة
  const claimed = row.used_at == null ? stmts.markRefreshUsed.run(now, row.id).changes === 1 : false;
  if (!claimed && row.used_at != null) {
    if (now - row.used_at <= REFRESH_GRACE_MS) {
      // سماحية السباق (ADR-008 §4): تبويبان يشاركان التخزين قد يدعان بالتزامن —
      // كلاهما يكمل بعائلة حية بدل تدمير متبادل. الحد المعلن: سباقٌ لحظي مع
      // دوران شرعي (اختراق متزامن للجلسة نفسها) قد يحصد زوجًا حيًا؛ السرقة
      // الكلاسيكية تقع بعد السماحية فتُكتشف وتُبطل الجلسة فورًا.
      metrics.inc("refresh_grace_hits");
    } else {
      // كشف إعادة الاستخدام: رمز مدوّر قديم عاد للتداول بعد السماحية
      metrics.inc("refresh_reuse_detected");
      stmts.revokeRefreshFamily.run(now, row.family_id, row.user_id);
      if (row.session_id) { stmts.revokeSessionById.run(now, row.session_id); sessionsRevoked(row.user_id, { jti: row.session_id }); } // v4-ع1
      return res.status(401).json({ error: "unauthorized" });
    }
  }
  const user = stmts.findUserById.get(row.user_id);
  if (!user) { metrics.inc("refresh_rejects"); return res.status(401).json({ error: "unauthorized" }); }
  // الإصدار المختوم: رفع token_version (تغيير كلمة/هوية/2FA/حذف) يقتل العائلة حتى لو فات موقع الاستدعاء
  if ((row.tv || 0) !== (user.token_version || 0)) {
    metrics.inc("refresh_rejects");
    stmts.revokeRefreshFamily.run(now, row.family_id, row.user_id);
    return res.status(401).json({ error: "unauthorized" });
  }
  // الجلسة الأم هيبة الرمز: مُبطلة من أي مكان ⇒ العائلة تموت معها
  const sess = row.session_id ? stmts.getSession.get(row.session_id) : null;
  if (!sess || sess.revoked_at || sess.user_id !== user.id) {
    metrics.inc("refresh_rejects");
    stmts.revokeRefreshFamily.run(now, row.family_id, row.user_id);
    return res.status(401).json({ error: "unauthorized" });
  }
  if (row.expires_at <= now) { metrics.inc("refresh_rejects"); return res.status(401).json({ error: "unauthorized" }); }
  const fresh = issueRefreshToken(user.id, row.session_id, user.token_version, {
    familyId: row.family_id, expiresAt: row.expires_at, deviceId: row.device_id,
  });
  stmts.touchSession.run(now, row.session_id);
  metrics.inc("refresh_rotations");
  setRefreshCookie(req, res, fresh);
  res.json({ token: signToken(user, row.session_id), refresh: fresh, user: publicUser(user) });
}));

// W3: الخروج يُبطل الجلسة الخادمية فعليًا — كانت تبقى حية حتى انتهاء صلاحيتها
// (رمز مسروق قبل الخروج كان يبقى صالحًا بعد الخروج!) + عائلة التحديث تموت + الكوكي يمسح
router.post("/logout", authRequired, (req, res) => {
  const jti = req.auth && req.auth.jti;
  if (jti) {
    stmts.revokeSessionById.run(Date.now(), jti);
    for (const f of stmts.getRefreshFamiliesBySession.all(jti)) {
      stmts.revokeRefreshFamily.run(Date.now(), f.family_id, req.user.id);
    }
    sessionsRevoked(req.user.id, { jti });
  }
  clearRefreshCookie(res);
  metrics.inc("logouts");
  res.json({ ok: true });
});

router.get("/me", authRequired, (req, res) => res.json({ user: publicUser(req.user) }));

router.get("/users/:username", authRequired, (req, res) => {
  const u = stmts.findUserByUsername.get(req.params.username);
  if (!u) return res.status(404).json({ error: "not found" });
  res.json({ user: { id: u.id, username: u.username, public_key: u.public_key, address: u.address } });
});

// التقنية 2: البحث بالعنوان المشتق — إضافة صديق دون معرفة اسمه
router.get("/users/by-address/:address", authRequired, (req, res) => {
  const u = stmts.findUserByAddress.get(req.params.address);
  if (!u) return res.status(404).json({ error: "address not found" });
  res.json({ user: { id: u.id, username: u.username, public_key: u.public_key, address: u.address } });
});

// المرحلة 3 (تقييم) — بث لحظي عند تبديل هوية E2EE: الخادم يعرّف مستمعًا يُشعر
// المحادثات المشتركة بـ peer-key:changed — تكميل لكشف WS-X الذي كان عند فتح المحادثة فقط
let onPublicKeyChanged = null;
function setOnPublicKeyChanged(fn) { onPublicKeyChanged = fn; }

// مراجعة 2026-12 (v4-ع1): خطاف إبطال الجلسات — يفصل مقابس WebSocket الحية فورًا.
// كان التحقق (token_version + jti) عند المصافحة حصرًا، فيبقى مقبس مُسرَق حيًا بعد
// تسجيل الخروج/تغيير كلمة المرور/فصل الجهاز: يستقبل الرسائل ويرسل كما لو أن شيئًا لم يكن.
function sessionsRevoked(userId, opts) {
  try { if (onSessionsRevoked) onSessionsRevoked(userId, opts || {}); } catch { /* الإشعار لا يمنع الاستجابة */ }
}
let onSessionsRevoked = null;
function setOnSessionsRevoked(fn) { onSessionsRevoked = fn; }

router.post("/update-public-key", authRequired, aw(async (req, res) => {
  const { publicKey, oldPassword } = req.body || {};
  if (typeof publicKey !== "string" || publicKey.length < 80) return res.status(400).json({ error: "invalid" });
  if (!isValidP256PublicKey(publicKey)) return res.status(400).json({ error: "invalid public key" });
  // إصلاح N-04 (مراجعة v2.0): تبديل هوية E2EE قرار حسّاس — يتطلب تأكيد كلمة المرور
  // ورفع token_version (يُبطِل كل الجلسات الأخرى فورًا) لمنع الانحراف الصامت برمز مسروق
  if (typeof oldPassword !== "string" || !oldPassword) return res.status(400).json({ error: "password confirmation required" });
  const row = stmts.findUserByUsername.get(req.user.username);
  const ok = await comparePassword(oldPassword, row.password_hash);
  if (!ok) return res.status(401).json({ error: "wrong password" });
  let address;
  try { address = deriveAddress(publicKey); } catch { return res.status(400).json({ error: "invalid public key" }); }
  const holder = stmts.findUserByAddress.get(address);
  if (holder && holder.id !== req.user.id) return res.status(409).json({ error: "public key already registered" });
  stmts.updatePublicKey.run(publicKey, address, req.user.id);
  stmts.bumpTokenVersion.run(req.user.id);
  stmts.deleteSessionsForUser.run(req.user.id);
  stmts.deleteRefreshTokensForUser.run(req.user.id); // YJ-11: عائلات التحديث تموت مع الإصدار
  sessionsRevoked(req.user.id); // v4-ع1: كل مقابس المستخدم تموت مع الإصدار
  // WS-3.2b: هوية جديدة = كل تغليفات الأجهزة القديمة تغلّف مفتاحًا ملغى — تُحذف
  // وسيعيد كل جهاز يملك الهوية الجديدة تغليفها عند أول مزامنة
  stmts.deleteDeviceKeyWrapsForUser.run(req.user.id);
  if (onPublicKeyChanged) onPublicKeyChanged(req.user.id);
  clearRefreshCookie(res); // W3: عائلة التحديث في الكوكي تموت مع الإصدار
  res.json({ ok: true, relogin: true, address });
}));

router.post("/change-password", authRequired, aw(async (req, res) => {
  const { oldPassword, newPassword } = req.body || {};
  if (typeof oldPassword !== "string" || typeof newPassword !== "string") return res.status(400).json({ error: "invalid" });
  if (!validPassword(newPassword)) return res.status(400).json({ error: "bad password" });
  const row = stmts.findUserByUsername.get(req.user.username);
  const ok = await comparePassword(oldPassword, row.password_hash);
  if (!ok) return res.status(401).json({ error: "wrong password" });
  stmts.updatePassword.run(await bcrypt.hash(newPassword, 12), req.user.id); // YJ-14
  stmts.bumpTokenVersion.run(req.user.id);
  stmts.deleteSessionsForUser.run(req.user.id);
  stmts.deleteRefreshTokensForUser.run(req.user.id); // YJ-11: عائلات التحديث تموت مع الإصدار
  sessionsRevoked(req.user.id); // v4-ع1: فصل مقابس كل الجلسات المُبطلة فورًا
  // إصلاح H-05: إبطال كل الجلسات القديمة فورًا — يتضمن الرمز الحالي نفسه
  clearRefreshCookie(res); // W3
  res.json({ ok: true, relogin: true });
}));

/* ================== إدارة الجلسات (P0-2) ================== */
router.get("/sessions", authRequired, (req, res) => {
  const rows = stmts.listSessions.all(req.user.id);
  res.json({
    sessions: rows.map((s) => ({
      id: s.id, created_at: s.created_at, last_seen_at: s.last_seen_at,
      user_agent: s.user_agent, ip: s.ip,
      device_id: s.device_id || null,
      device_name: s.device_name || null,
      current: req.auth.jti === s.id,
    })),
  });
});

router.delete("/sessions/:id", authRequired, (req, res) => {
  const id = String(req.params.id || "");
  const r = stmts.revokeSession.run(Date.now(), id, req.user.id);
  if (!r.changes) return res.status(404).json({ error: "session not found" });
  stmts.deleteRefreshTokensForSession.run(id); // YJ-11: عائلة الجلسة المُبطلة تموت معها
  sessionsRevoked(req.user.id, { jti: id }); // v4-ع1: مقبس الجلسة المُبطلة يموت فورًا لا عند المصافحة التالية
  res.json({ ok: true, relogin: req.auth.jti === id });
});

/* ================== إدارة الأجهزة (WS-3.2) ================== */
router.get("/devices", authRequired, (req, res) => {
  const rows = stmts.listDevices.all(req.user.id);
  const cur = req.auth.jti ? stmts.getSession.get(req.auth.jti) : null;
  const curId = cur ? cur.device_id : null;
  res.json({
    devices: rows.map((d) => ({ ...d, current: !!curId && d.id === curId })),
  });
});

// فصل جهاز: يُبطل الجهاز وجميع جلساته — الجهاز الحالي = خروج فوري
// كما يحذف حمولة مفاتيحه المغلّفة فورًا: جهاز مُفصول لا يُعاد إحياؤه ولا يُحَفَّظ له شيء
router.delete("/devices/:id", authRequired, (req, res) => {
  const id = String(req.params.id || "");
  const r = stmts.revokeDevice.run(Date.now(), id, req.user.id);
  if (!r.changes) return res.status(404).json({ error: "device not found" });
  const cur = req.auth.jti ? stmts.getSession.get(req.auth.jti) : null;
  const isCurrentDevice = !!(cur && cur.device_id === id);
  stmts.deleteSessionsForDevice.run(req.user.id, id);
  stmts.deleteRefreshTokensForDevice.run(req.user.id, id); // YJ-11: عائلات الجهاز الفصل تموت معه
  stmts.deleteDeviceKeyWrap.run(req.user.id, id);
  sessionsRevoked(req.user.id, { deviceId: id }); // v4-ع1: مقابس الجهاز المفصول تموت فورًا
  logDeviceEvent(req.user.id, id, "revoked"); // F5-ت24
  metrics.inc("device_revocations");
  res.json({ ok: true, relogin: isCurrentDevice });
});

// F5-ت24: سجل أحداث الأجهزة — تشغيلي بلا محتوى رسائل، لصاحب الأجهزة فقط
router.get("/devices/events", authRequired, (req, res) => {
  res.json({ events: stmts.listDeviceEvents.all(req.user.id) });
});

/* ================== نقل المفاتيح بين الأجهزة (WS-3.2b) ==================
   جهاز المالك يغلّف مفاتيح الحساب (هويته) إلى المفتاح العام لجهاز آخر من
   أجهزته: ECDH(جهاز المرسل، جهاز المستقبل) + AES-GCM. المخدم ينقل الحمولة
   معتمًا فقط — لا يملك أي مفتاح خاص فلا يستطيع فكها أبدًا. تُرفض التغليفة
   إن لم يكن المرسل/المستقبل جهازَي المالك نفسه، أو لم يطق مفتاح المرسل
   المعلن مفتاحَ جهازه المسجّل فعليًا (سلامة السلسلة). */
const WRAP_FIELD_RE = /^[A-Za-z0-9+/=]+$/;
function validWrapPayload(p) {
  if (!p || typeof p !== "object") return false;
  const base = ["wrapped_key", "iv", "sender_public_key"].every((k) =>
    typeof p[k] === "string" && p[k].length >= 16 && p[k].length <= 4096 && WRAP_FIELD_RE.test(p[k])
  );
  if (!base) return false;
  // M3.3: الحقول الهجينة اختيارية — إن وُجد kc وجب f:"dpqw1" وطول معقول (نص KEM 1088 بايت)
  if (p.kc != null) {
    if (p.f !== "dpqw1") return false;
    if (typeof p.kc !== "string" || p.kc.length < 100 || p.kc.length > 2000 || !WRAP_FIELD_RE.test(p.kc)) return false;
  }
  return true;
}
// المرسل يغلّف مفاتيح الحساب إلى جهاز مستقبل مسجّل لنفس المستخدم
router.post("/devices/key-wrap", authRequired, (req, res) => {
  const { deviceId, fromDeviceId, payload } = req.body || {};
  if (typeof deviceId !== "string" || typeof fromDeviceId !== "string" || !validWrapPayload(payload)) {
    metrics.inc("device_key_wrap_rejects");
    return res.status(400).json({ error: "invalid payload" });
  }
  const target = stmts.getDeviceForUser.get(deviceId, req.user.id);
  if (!target || target.revoked_at) return res.status(404).json({ error: "device not found" });
  // جهاز بلا مفتاح عام لا يستطيع الفك أبدًا — التغليفة له بلا جدوى
  if (!target.device_public_key) return res.status(400).json({ error: "target device has no device key" });
  const sender = stmts.getDeviceForUser.get(fromDeviceId, req.user.id);
  if (!sender || sender.revoked_at) return res.status(404).json({ error: "sender device not found" });
  if (!sender.device_public_key || payload.sender_public_key !== sender.device_public_key) {
    metrics.inc("device_key_wrap_rejects");
    return res.status(400).json({ error: "sender key mismatch" });
  }
  stmts.upsertDeviceKeyWrap.run(deviceId, req.user.id, JSON.stringify(payload), fromDeviceId, Date.now());
  metrics.inc("device_key_wraps");
  res.json({ ok: true });
});
// المستقبل (الجهاز الحالي للجلسة) يجلب حمولته المغلّفة ليفكّها محليًا بمفتاح جهازه
router.get("/devices/key-wrap", authRequired, (req, res) => {
  const cur = req.auth.jti ? stmts.getSession.get(req.auth.jti) : null;
  if (!cur || !cur.device_id) return res.status(404).json({ error: "no device bound to session" });
  const row = stmts.getDeviceKeyWrap.get(cur.device_id, req.user.id);
  if (!row) return res.status(404).json({ error: "no wrap for this device" });
  res.json({ payload: JSON.parse(row.payload), from_device_id: row.from_device_id, updated_at: row.updated_at });
});

/* ================== ربط الأجهزة بالتحقق البصري المتبادل (WS-3.2c / M2.3) ==================
   جهاز المالك يولّد زوج مفاتيح P-256 عابرًا ويضع في QR: {v, u, id, pub}.
   الجهاز الجديد يمسح QR ويشير عند الخادم بمفتاحه العام العابر نفسه.
   كل جهاز يعرض الرقم الأمني H(pubA|pubB) + 3 كلمات عربية — متطابقان
   للطرفين بلا استبدال، ومختلفان فور أي استبدال مفتاح (كشف MITM بصريًا).
   الخادم ناقل أعمى فقط: لا يملك أي مفتاح خاص فلا يستطيع اشتقاق السر ولا
   تزوير الرقم الأمني. الجلسات في الذاكرة بسقف ومهلة قصيرة — بلا قاعدة
   بيانات ولا أثر بعدها. */
const DEVICE_LINK_TTL_MS = (() => {
  const n = Number(process.env.DEVICE_LINK_TTL_MS);
  return Number.isFinite(n) && n > 0 ? n : 5 * 60 * 1000;
})();
const DEVICE_LINKS_PER_USER_MAX = 3;
const LINK_ID_RE = /^[A-Za-z0-9_-]{16,64}$/;
const deviceLinks = new Map(); // `${userId}|${linkId}` -> { userId, linkId, pubA, pubB, createdAt }

function sweepDeviceLinks(now) {
  for (const [k, s] of deviceLinks) {
    if (now - s.createdAt > DEVICE_LINK_TTL_MS) deviceLinks.delete(k);
  }
}

function activeDeviceLinkCount(userId) {
  let n = 0;
  for (const s of deviceLinks.values()) if (s.userId === userId) n++;
  return n;
}

// مفتاح عام مكشوف: base64 قياسي بطول معقول (SPKI DER لـP-256 ≈ 124 حرفًا)
function validLinkPub(pub) {
  return typeof pub === "string" && pub.length >= 64 && pub.length <= 2048 && WRAP_FIELD_RE.test(pub);
}

// بدء جلسة ربط: جهاز المالك يعلن (linkId, pubA) الموجّهين إلى QR
router.post("/devices/link/start", authRequired, (req, res) => {
  const { linkId, pub } = req.body || {};
  if (!LINK_ID_RE.test(String(linkId || ""))) return res.status(400).json({ error: "invalid linkId" });
  if (!validLinkPub(pub)) return res.status(400).json({ error: "invalid public key" });
  sweepDeviceLinks(Date.now());
  const key = `${req.user.id}|${linkId}`;
  if (!deviceLinks.has(key)) {
    if (activeDeviceLinkCount(req.user.id) >= DEVICE_LINKS_PER_USER_MAX) {
      metrics.inc("device_link_rejects");
      return res.status(429).json({ error: "too many active links" });
    }
    deviceLinks.set(key, { userId: req.user.id, linkId: String(linkId), pubA: pub, pubB: null, createdAt: Date.now() });
  } else {
    deviceLinks.get(key).createdAt = Date.now(); // نبض المالك يمدّ المهلة
  }
  metrics.inc("device_link_starts");
  res.json({ ok: true, ttlMs: DEVICE_LINK_TTL_MS });
});

// إشارة الجهاز الجديد: يمسح QR فيرفع مفتاحه العام العابر (pubB) لجلسة المالك
router.post("/devices/link/claim", authRequired, (req, res) => {
  const { linkId, pub, owner } = req.body || {};
  if (!LINK_ID_RE.test(String(linkId || "")) || !validLinkPub(pub)) {
    return res.status(400).json({ error: "invalid payload" });
  }
  // تحكم إيجابي: المالك في QR يجب أن يطابق صاحب الرمز — لا ادعاء عبر مستخدم آخر
  if (String(owner || "") !== req.user.username) {
    metrics.inc("device_link_rejects");
    return res.status(403).json({ error: "owner mismatch" });
  }
  // فحص الجلسة المستهدفة أولًا: منتهية معلومة = 410 دقيقة، مجهولة = 404 بعد المسح
  const key = `${req.user.id}|${linkId}`;
  const s = deviceLinks.get(key);
  if (!s) {
    sweepDeviceLinks(Date.now());
    return res.status(404).json({ error: "link session not found" });
  }
  if (Date.now() - s.createdAt > DEVICE_LINK_TTL_MS) {
    deviceLinks.delete(key);
    return res.status(410).json({ error: "link expired" });
  }
  if (s.pubB) return res.status(409).json({ error: "already claimed" });
  s.pubB = pub;
  metrics.inc("device_link_claims");
  res.json({ ok: true, pubA: s.pubA }); // صدى مفتاح المالك ليتأكد المستلم من الجلسة
});

// استطلاع المالك: يجلب مفتاح الجهاز الجديد ليحسب الرقم الأمني ويعرضه
router.get("/devices/link/:linkId", authRequired, (req, res) => {
  const linkId = String(req.params.linkId || "");
  if (!LINK_ID_RE.test(linkId)) return res.status(400).json({ error: "invalid linkId" });
  // فحص الجلسة المستهدفة أولًا: منتهية معلومة = 410 دقيقة، مجهولة = 404 بعد المسح
  const key = `${req.user.id}|${linkId}`;
  const s = deviceLinks.get(key);
  if (!s) {
    sweepDeviceLinks(Date.now());
    return res.status(404).json({ error: "link session not found" });
  }
  if (Date.now() - s.createdAt > DEVICE_LINK_TTL_MS) {
    deviceLinks.delete(key);
    return res.status(410).json({ error: "link expired" });
  }
  res.json({ claimed: !!s.pubB, pubB: s.pubB, pubA: s.pubA });
});

// M3.3: نشر مفتاح ML-KEM-768 العام للجهاز الحالي — التغليفات الهجينة dpqw1 تُبنى
// تلقائيًا عند توفره. الخام 1184 بايت (b64 ≈ 1578 حرفًا)؛ الخاص لا يقبل الإرسال أصلًا.
router.post("/devices/pq-key", authRequired, (req, res) => {
  const cur = req.auth.jti ? stmts.getSession.get(req.auth.jti) : null;
  if (!cur || !cur.device_id) return res.status(404).json({ error: "no device bound to session" });
  const pqKey = String((req.body || {}).pqKey || "");
  // الحكم على الطول الخام بعد الفك — 1184 بايت (FIPS 203 ML-KEM-768) حسمًا واحدًا
  if (pqKey.length < 1570 || pqKey.length > 1590 || !/^[A-Za-z0-9+/=]+$/.test(pqKey)) {
    metrics.inc("device_pq_key_rejects");
    return res.status(400).json({ error: "invalid pq key" });
  }
  const raw = Buffer.from(pqKey, "base64");
  if (raw.length !== 1184) {
    metrics.inc("device_pq_key_rejects");
    return res.status(400).json({ error: "invalid pq key length" });
  }
  const r = stmts.setDevicePqKey.run(pqKey, Date.now(), cur.device_id, req.user.id);
  if (!r.changes) return res.status(404).json({ error: "device not found" });
  metrics.inc("device_pq_keys");
  res.json({ ok: true });
});

/* ================== 2FA / TOTP (P0-2) ================== */
router.post("/2fa/setup", authRequired, aw(async (req, res) => {
  const row = stmts.findTotpById.get(req.user.id);
  if (row.totp_enabled) return res.status(400).json({ error: "2FA already enabled" });
  // مراجعة 2026-12 (v4-ع2): تفعيل 2FA يتطلب تأكيد كلمة المرور — سلسلة «رمز وصول مسروق
  // (نافذة 15د) → setup → verify» كانت تقفل الحساب خلف TOTP يملكه المهاجم حصرًا
  // (والتعطيل نفسه يتطلب رمزًا لا يملكه المالك). نفس حجية update-public-key/change-password.
  const ok = await comparePassword(String((req.body || {}).password || ""), row.password_hash);
  if (!ok) return res.status(401).json({ error: "wrong password" });
  const secret = base32Encode(crypto.randomBytes(20));
  stmts.setTotpSecret.run(secret, req.user.id);
  const label = encodeURIComponent("Yijeeb:" + row.username);
  res.json({
    secret,
    otpauth_url: `otpauth://totp/${label}?secret=${secret}&issuer=Yijeeb&algorithm=SHA1&digits=6&period=30`,
  });
}));

router.post("/2fa/verify", authRequired, (req, res) => {
  const { code } = req.body || {};
  const row = stmts.findTotpById.get(req.user.id);
  if (!row || !row.totp_secret) return res.status(400).json({ error: "run setup first" });
  if (row.totp_enabled) return res.status(400).json({ error: "2FA already enabled" });
  // تدقيق التقرير الخارجي (P0): تفعيل 2FA مسار تخمين أيضًا — كان بلا حارس
  // محاولات بينما login و/2fa/disable يحرسانهما؛ نفس نمط R2-ث3 لكل حساب.
  if (!mfaGuard.allowed(row.id)) return res.status(429).json({ error: "too many 2fa attempts" });
  if (!verifyTotp(row.totp_secret, code)) {
    mfaGuard.recordFail(row.id);
    return res.status(401).json({ error: "invalid 2fa code" });
  }
  mfaGuard.reset(row.id);
  stmts.enableTotp.run(row.id);
  stmts.clearRecoveryCodes.run(row.id);
  clearRefreshCookie(res); // W3: تفعيل 2FA يُبطل الكوكي مع بقية الجلسات
  const codes = generateRecoveryCodes();
  for (const c of codes) stmts.insertRecoveryCode.run(row.id, hashCode(c));
  // تفعيل 2FA يُبطل كل الجلسات الأخرى (ورمز الحالي) — إعادة دخول بـ2FA
  stmts.bumpTokenVersion.run(row.id);
  stmts.deleteSessionsForUser.run(row.id);
  stmts.deleteRefreshTokensForUser.run(row.id); // YJ-11
  sessionsRevoked(row.id); // v4-ع1
  res.json({ ok: true, relogin: true, recovery_codes: codes });
});

router.post("/2fa/disable", authRequired, aw(async (req, res) => {
  const { password, code } = req.body || {};
  const row = stmts.findTotpById.get(req.user.id);
  if (!row || !row.totp_enabled) return res.status(400).json({ error: "2FA not enabled" });
  const ok = await comparePassword(String(password || ""), row.password_hash);
  if (!ok) return res.status(401).json({ error: "wrong password" });
  // جولة 2026-12 (R2-ث3): نفس الحارس — تعطيل 2FA مسار تخمين أيضًا
  if (!mfaGuard.allowed(row.id)) return res.status(429).json({ error: "too many 2fa attempts" });
  if (!verifySecondFactor(row, code)) {
    mfaGuard.recordFail(row.id);
    return res.status(401).json({ error: "invalid 2fa code" });
  }
  mfaGuard.reset(row.id);
  stmts.disableTotp.run(row.id);
  stmts.clearRecoveryCodes.run(row.id);
  stmts.bumpTokenVersion.run(row.id);
  stmts.deleteSessionsForUser.run(row.id);
  stmts.deleteRefreshTokensForUser.run(row.id); // YJ-11
  clearRefreshCookie(res); // W3: تعطيل 2FA يمحو كوكي الجلسة أيضًا
  sessionsRevoked(row.id); // v4-ع1
  res.json({ ok: true, relogin: true });
}));

/* ================== Key Backup ================== */
router.post("/key-backup", authRequired, (req, res) => {
  const { ciphertext, iv, salt, iterations } = req.body || {};
  if (typeof ciphertext !== "string" || typeof iv !== "string" || typeof salt !== "string") {
    return res.status(400).json({ error: "invalid payload" });
  }
  if (!Number.isInteger(iterations) || iterations < 100000) return res.status(400).json({ error: "iterations too low" });
  stmts.upsertKeyBackup.run(req.user.id, ciphertext, iv, salt, iterations, Date.now());
  res.json({ ok: true });
});

router.get("/key-backup", authRequired, (req, res) => {
  const row = stmts.getKeyBackup.get(req.user.id);
  if (!row) return res.status(404).json({ error: "no backup" });
  res.json(row);
});

router.delete("/key-backup", authRequired, (req, res) => {
  stmts.deleteKeyBackup.run(req.user.id);
  res.json({ ok: true });
});

module.exports = {
  router, verifyToken, JWT_SECRET, authRequired, sessionValid, generateTotpCode, verifyTotp, verifyTotpAt, verifyTotpStep, hotp, resolveDevice, setOnPublicKeyChanged,
  setOnSessionsRevoked, sessionsRevoked,
  // G-1: مساعدات مسار جوجل (server/google.js) — نفس دلالات الدخول والجلسات
  createSession, signToken, publicUser, verifySecondFactor, USERNAME_RE,
  // YJ-11 (ADR-008): إصدار الزوج كاملًا لكل مواقع الدخول
  issueSessionTokens, issueRefreshToken, ACCESS_TOKEN_TTL, REFRESH_TTL_MS, REFRESH_GRACE_MS, hashToken,
};
