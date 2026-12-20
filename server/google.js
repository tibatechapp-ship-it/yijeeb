/* ============================================================
   G-1: الدخول عبر جوجل + الحفظ السحابي المشفر للمراسلات
   ============================================================
   الفلسفة الأمنية (نفس خط يجيب):
   - تحقق RS256 يدوي بلا اعتماديات خارجية: التوقيع يُراجع مقابل
     مفاتيح جوجل العامة (JWKS) مع خزن مؤقت، وaud/iss/exp/email_verified
     كلها مفروضة — لا يقبل الخادم ادعاءً غير مُثبت توقيعيًا.
   - الربط بالبريد الموثق فقط (email_verified=true من جوجل) — حساب
     بكلمة مرور يُربط بحساب جوجل صاحب البريد نفسه، و2FA المفعلة
     تُطلب قبل إصدار الجلسة كما في /login تمامًا.
   - الحساب الجديد يتطلب مفتاحًا عامًا E2EE (نفس قواعد /register):
     الدخول عبر جوجل لا يخترق نموذج «الخادم لا يرى المحتوى أبدًا».
   - النسخة السحابية: الخادم يخزن مغلّفًا مشفرًا بعبارة العميل
     (PBKDF2 + AES-GCM) معتمًا — لا عبارة ولا محتوى عنده.
   يُفعَّل بضبط GOOGLE_CLIENT_ID فقط — بدونه كل مسارات جوجل تُرجع
   503 والواجهة تخفي الزر (ودون أي أصول جوجل في CSP إطلاقًا).
   ============================================================ */
const express = require("express");
const crypto = require("crypto");
const { stmts } = require("./db");
const { deriveAddress, isValidP256PublicKey } = require("./address");
const metrics = require("./metrics");
const aw = require("./aw"); // hardening-r2 م3: كل معالج async يُغلّف
const {
  createSession, publicUser, verifySecondFactor, resolveDevice, issueSessionTokens,
} = require("./auth");
// جولة المراجعة 2026-12-17: نفس حارس محاولات 2FA المستخدم في /login و/2fa/disable —
// مسار جوجل كان يسمح بتخمين رمز التحقق بلا حصر لكل حساب (الحد IP الوحيد لا يكفي)
const mfaGuard = require("./mfa-guard");

const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || "";
const GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs";
const JWKS_TTL_MS = 60 * 60 * 1000; // ساعة — مفاتيح جوجل تدور ببطء
const ID_TOKEN_MAX_CHARS = 4096;

let jwksCache = { keys: null, at: 0 };
async function fetchJwksDefault() {
  if (jwksCache.keys && Date.now() - jwksCache.at < JWKS_TTL_MS) return jwksCache.keys;
  // P0 (مراجعة 2026-12-20): مهلة 8 ثوانٍ — جلب بلا مهلة كان يعلق مسار الدخول عند تعطل الشبكة
  const res = await fetch(GOOGLE_JWKS_URL, { signal: AbortSignal.timeout(8000) });
  if (!res.ok) throw new Error("jwks_fetch_failed");
  const data = await res.json();
  if (!Array.isArray(data.keys) || !data.keys.length) throw new Error("jwks_bad_shape");
  // أحدث فوز فقط — سباق جلبين متزامنين يكتب بنفس الشكل فلا ضرر، والتحديث الكلي يتجاوز إنذار المجمّع
  jwksCache = { keys: data.keys, at: Date.now() };
  return jwksCache.keys;
}
// للاختبارات: حقن مُجيب JWKS وهمي بدل الشبكة
let jwksFetcher = fetchJwksDefault;
function __setJwksFetcher(fn) { jwksFetcher = fn; }

function b64uJson(part) {
  return JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
}

/* تحقق كامل من ID Token لجوجل (RS256) — يعيد الحمولة أو يرمي خطأ موصوفًا */
async function verifyGoogleIdToken(idToken, { clientId, fetchJwks = jwksFetcher, now = Date.now() } = {}) {
  const token = String(idToken || "");
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) throw new Error("malformed");
  let header, payload;
  try { header = b64uJson(parts[0]); payload = b64uJson(parts[1]); }
  catch { throw new Error("malformed"); }
  // لا alg="none" ولا HS256 — RS256 حصرًا مع kid يطابق مفتاح جوجل
  if (!header || header.alg !== "RS256") throw new Error("bad_alg");
  if (typeof header.kid !== "string" || !header.kid) throw new Error("missing_kid");
  const keys = await fetchJwks();
  // kid يجب أن يطابق حرفيًا — أول مفتاح لا يُقبل بدل المطلوب
  const jwk = keys.find((k) => k && k.kid === header.kid && k.kty === "RSA"
    && (!Array.isArray(k.key_ops) || k.key_ops.includes("verify")));
  if (!jwk) throw new Error("unknown_kid");
  let pub;
  try { pub = crypto.createPublicKey({ key: jwk, format: "jwk" }); }
  catch { throw new Error("bad_jwk"); }
  const sig = Buffer.from(parts[2], "base64url");
  const data = Buffer.from(parts[0] + "." + parts[1], "utf8");
  const ok = crypto.verify("sha256", data, pub, sig);
  if (!ok) throw new Error("bad_signature");
  // قيود الحمولة
  const leeway = 60_000;
  if (!payload || typeof payload !== "object") throw new Error("bad_payload");
  const iss = payload.iss;
  if (iss !== "accounts.google.com" && iss !== "https://accounts.google.com") throw new Error("bad_iss");
  if (!clientId || payload.aud !== clientId) throw new Error("bad_audience");
  if (typeof payload.exp !== "number" || payload.exp * 1000 <= now - leeway) throw new Error("expired");
  if (typeof payload.iat === "number" && payload.iat * 1000 > now + leeway) throw new Error("future_iat");
  // مراجعة 2026-12 (v4-و3): حد عمر للرمز — ID Token يُسلَّم لـJS الصفحة ويبقى صالحًا حتى
  // ساعة؛ تسريبه يكفي لتوليد جلسة كاملة مرارًا داخل تلك الساعة. التفاعل الدخول لحظي،
  // فلا مبرر لرمز أقدم من 10 دقائق — نافذة إعادة التشغيل تنكمش من ~ساعة إلى ~10د.
  // الحل الأسمي (تدفق nonce مع GIS) خطوة عميل موثقة للجولة القادمة.
  if (typeof payload.iat !== "number" || payload.iat * 1000 < now - 10 * 60_000) throw new Error("stale_iat");
  if (payload.email && payload.email_verified !== true) throw new Error("email_unverified");
  if (typeof payload.sub !== "string" || !payload.sub || payload.sub.length > 255) throw new Error("bad_sub");
  return payload;
}

/* اسم مستخدم مقبول من بريد جوجل — بلا تصادمات (لاحقات رقمية) */
function usernameFromEmail(email) {
  let base = String(email || "").split("@")[0].toLowerCase().replace(/[^a-z0-9_]/g, "").slice(0, 18);
  if (!/^[a-z0-9_]{3,24}$/.test(base)) base = "user" + crypto.randomBytes(3).toString("hex");
  let u = base;
  for (let i = 1; i <= 99; i++) {
    if (!stmts.findUserByUsername.get(u)) return u;
    u = (base.slice(0, 20) + "_" + i).slice(0, 24);
  }
  return "user" + crypto.randomBytes(4).toString("hex");
}

const router = express.Router();

/* إعدادات الواجهة: هل جوجل مفعّل؟ ومعرّف العميل لزر GIS */
router.get("/google/config", (_req, res) => {
  res.json({ enabled: !!GOOGLE_CLIENT_ID, clientId: GOOGLE_CLIENT_ID || null });
});

/* الدخول/الربط/التسجيل عبر جوجل — مسار واحد بثلاث نتائج:
   جلسة قائمة (google_sub) · ربط بريد موثق (+2FA إن مفعلة) · حساب جديد (يطلب publicKey) */
router.post("/google", aw(async (req, res) => {
  if (!GOOGLE_CLIENT_ID) return res.status(503).json({ error: "google_login_disabled" });
  const { credential, code, publicKey, locale } = req.body || {};
  if (typeof credential !== "string" || !credential || credential.length > ID_TOKEN_MAX_CHARS) {
    return res.status(400).json({ error: "invalid payload" });
  }
  let payload;
  try { payload = await verifyGoogleIdToken(credential, { clientId: GOOGLE_CLIENT_ID }); }
  catch (e) {
    metrics.inc("google_auth_failures");
    return res.status(401).json({ error: "invalid google token", reason: String(e.message) });
  }

  // 1) حساب مرتبط بهوية جوجل مسبقًا — دخول مباشر (مع 2FA إن مفعلة)
  let row = stmts.findUserByGoogleSub.get(payload.sub);
  if (row && row.totp_enabled) {
    if (!code) return res.json({ totp_required: true, user: publicUser(row) });
    if (!mfaGuard.allowed(row.id)) return res.status(429).json({ error: "too many 2fa attempts" });
    if (!verifySecondFactor(row, code)) {
      mfaGuard.recordFail(row.id);
      return res.status(401).json({ error: "invalid 2fa code" });
    }
    mfaGuard.reset(row.id);
  }
  if (!row) {
    // 2) ربط: بريد جوجل موثق يطابق حسابًا قائمًا (البريد مؤكد من جوجل نفسه)
    const email = typeof payload.email === "string" ? payload.email.toLowerCase() : null;
    const linked = email ? stmts.findUserByEmail.get(email) : null;
    if (linked) {
      if (linked.totp_enabled) {
        if (!code) return res.json({ totp_required: true, user: publicUser(linked) });
        if (!mfaGuard.allowed(linked.id)) return res.status(429).json({ error: "too many 2fa attempts" });
        if (!verifySecondFactor(linked, code)) {
          mfaGuard.recordFail(linked.id);
          return res.status(401).json({ error: "invalid 2fa code" });
        }
        mfaGuard.reset(linked.id);
      }
      if (!linked.google_sub) {
        stmts.setGoogleIdentity.run(payload.sub, email, linked.id);
        metrics.inc("google_links");
      }
      row = stmts.findUserByGoogleSub.get(payload.sub);
    }
  }
  if (!row) {
    // 3) حساب جديد — مفتاح عام E2EE إلزامي (نفس قواعد /register)
    if (typeof publicKey !== "string" || publicKey.length < 80) {
      return res.json({ needs_keys: true });
    }
    // نفس قواعد /register: نقطة P-256 على المنحنى حصرًا
    if (!isValidP256PublicKey(publicKey)) return res.status(400).json({ error: "invalid public key" });
    let address;
    try { address = deriveAddress(publicKey); } catch { return res.status(400).json({ error: "invalid public key" }); }
    if (stmts.findUserByAddress.get(address)) return res.status(409).json({ error: "public key already registered" });
    const email = typeof payload.email === "string" && payload.email_verified === true ? String(payload.email).toLowerCase() : null;
    // بريد موثق غير مأخوذ (فحصنا الربط أعلاه) يُسجل — غير الموثق لا يُسجل أصلًا
    const username = usernameFromEmail(email || payload.sub);
    // KWAEN-4 (BK-003 2026-12-20): كان يُخزَّن هاش bcrypt لكلمة عشوائية مُهمَلة —
    // يجعل الحساب المرتبط لاحقًا يبدو «ذات كلمة مرور» ويقفز فوق تأكيد الحذف،
    // ويجعل المقارنة على «» ترمي. الحساب الصرف بجوجل بلا كلمة مرور محلية: "" صراحةً.
    const loc = ["ar", "en", "fr"].includes(locale) ? locale : "ar";
    let info;
    try {
      info = stmts.insertGoogleUser.run(username, email, payload.sub, email, "", publicKey, address, loc, Date.now());
    } catch (e) {
      return res.status(409).json({ error: "username taken" });
    }
    row = stmts.findUserById.get(info.lastInsertRowid);
    metrics.inc("google_signups");
  }

  const deviceId = resolveDevice(row.id, req.body);
  const jti = createSession(row.id, req, deviceId);
  const user = publicUser(row);
  metrics.inc("google_logins");
  // YJ-11: الزوج كاملًا — وصول قصير + تحديث دوّار بنفس دلالات الدخول بكلمة المرور
  res.json({ ...issueSessionTokens(user, jti, deviceId), user });
}));

module.exports = { router, verifyGoogleIdToken, __setJwksFetcher, GOOGLE_CLIENT_ID };
