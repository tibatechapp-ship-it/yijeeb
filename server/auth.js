const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const QRCode = require("qrcode");
const { stmts } = require("./db");
const { deriveAddress } = require("./address");
const totp = require("./totp");

const router = express.Router();

const JWT_SECRET = process.env.JWT_SECRET || "dev-only-insecure-change-me";
const JWT_EXPIRES = "30d";

if (!process.env.JWT_SECRET) {
  if (process.env.NODE_ENV === "production") {
    console.error("FATAL: JWT_SECRET must be set in production");
    process.exit(1);
  }
  // إصلاح N-05 (مراجعة v2.0): تحذير صارخ دائمًا عند سر التطوير الثابت — هذا الوضع للاختبار المحلي فقط
  console.error("⚠ تحذير أمني: JWT_SECRET غير مضبوط — يعمل الخادم بسر تطوير ثابت معروف. ممنوع في أي نشر عام!");
}

const USERNAME_RE = /^[a-zA-Z0-9_]{3,24}$/;

function signToken(user) {
  // إصلاح H-05: الرمز مختوم بإصدار token_version — رفع الإصدار يقتل كل الجلسات القديمة فورًا
  return jwt.sign({ sub: user.id, username: user.username, tv: user.token_version || 0 }, JWT_SECRET, { expiresIn: JWT_EXPIRES });
}
function verifyToken(token) {
  try { return jwt.verify(token, JWT_SECRET); } catch { return null; }
}
function authRequired(req, res, next) {
  const h = req.headers.authorization || "";
  const t = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!t) return res.status(401).json({ error: "unauthorized" });
  const p = verifyToken(t);
  if (!p) return res.status(401).json({ error: "unauthorized" });
  const user = stmts.findUserById.get(p.sub);
  if (!user) return res.status(401).json({ error: "unauthorized" });
  // إصلاح H-05: رمز بإصدار أقدم من الحالي (بعد تغيير كلمة المرور) مرفوض
  if ((p.tv || 0) !== (user.token_version || 0)) return res.status(401).json({ error: "unauthorized" });
  req.user = user;
  next();
}

router.post("/register", async (req, res) => {
  const { username, password, publicKey, locale } = req.body || {};
  if (typeof username !== "string" || typeof password !== "string") {
    return res.status(400).json({ error: "invalid payload" });
  }
  const u = username.trim();
  if (!USERNAME_RE.test(u)) return res.status(400).json({ error: "bad username" });
  if (password.length < 6 || password.length > 72) return res.status(400).json({ error: "bad password" });
  if (typeof publicKey !== "string" || publicKey.length < 80) return res.status(400).json({ error: "public key required" });

  if (stmts.findUserByUsername.get(u)) return res.status(409).json({ error: "username taken" });

  // التقنية 2: العنوان يُشتق من المفتاح العام على الخادم — لا يُرسله العميل أبدًا (ضد الانتحال)
  let address;
  try { address = deriveAddress(publicKey); } catch { return res.status(400).json({ error: "invalid public key" }); }
  if (stmts.findUserByAddress.get(address)) return res.status(409).json({ error: "public key already registered" });

  const hash = await bcrypt.hash(password, 10);
  let info;
  try {
    info = stmts.insertUser.run(u, hash, publicKey, address, locale || "ar", Date.now());
  } catch (e) {
    return res.status(409).json({ error: "username taken" });
  }
  const user = stmts.findUserById.get(info.lastInsertRowid);
  res.json({ token: signToken(user), user });
});

router.post("/login", async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== "string" || typeof password !== "string") {
    return res.status(400).json({ error: "invalid payload" });
  }
  const row = stmts.findUserByUsername.get(username.trim());
  if (!row) return res.status(401).json({ error: "wrong credentials" });
  const ok = await bcrypt.compare(password, row.password_hash);
  if (!ok) return res.status(401).json({ error: "wrong credentials" });

  // التقنية 5: حساب بحماية ثنائية — كلمة المرور وحدها لا تصدر رمزًا
  const mfa = stmts.getMfa.get(row.id);
  if (mfa && mfa.enabled) {
    const challenge = jwt.sign(
      { sub: row.id, purpose: "mfa", tv: row.token_version || 0 },
      JWT_SECRET, { expiresIn: "5m" }
    );
    return res.status(401).json({ error: "mfa_required", challenge });
  }

  const user = { id: row.id, username: row.username, locale: row.locale, public_key: row.public_key, address: row.address, created_at: row.created_at, token_version: row.token_version || 0 };
  res.json({ token: signToken(user), user });
});

// الخطوة الثانية: تحقق TOTP أو رمز استعادة
router.post("/login/mfa", async (req, res) => {
  const { challenge, code } = req.body || {};
  if (typeof challenge !== "string" || typeof code !== "string") return res.status(400).json({ error: "invalid payload" });
  let p;
  try { p = jwt.verify(challenge, JWT_SECRET); } catch { return res.status(401).json({ error: "challenge expired" }); }
  if (p.purpose !== "mfa") return res.status(401).json({ error: "challenge expired" });
  const user = stmts.findUserById.get(p.sub);
  if (!user) return res.status(401).json({ error: "challenge expired" });
  if ((p.tv || 0) !== (user.token_version || 0)) return res.status(401).json({ error: "challenge expired" });

  const mfa = stmts.getMfa.get(user.id);
  if (!mfa || !mfa.enabled) return res.status(401).json({ error: "unauthorized" });

  if (totp.totpVerify(code, mfa.secret)) return res.json({ token: signToken(user), user });

  // رمز استعادة يُستهلك مرة واحدة
  if (mfa.recovery) {
    const hashes = JSON.parse(mfa.recovery);
    for (let i = 0; i < hashes.length; i++) {
      if (hashes[i] && await bcrypt.compare(code.trim().toUpperCase(), hashes[i])) {
        hashes[i] = null; // استُهلك
        stmts.upsertMfa.run(user.id, mfa.secret, 1, JSON.stringify(hashes), Date.now());
        return res.json({ token: signToken(user), user, recoveryUsed: true });
      }
    }
  }
  return res.status(401).json({ error: "wrong code" });
});

router.get("/me", authRequired, (req, res) => res.json({ user: req.user }));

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

router.post("/update-public-key", authRequired, async (req, res) => {
  const { publicKey, oldPassword } = req.body || {};
  if (typeof publicKey !== "string" || publicKey.length < 80) return res.status(400).json({ error: "invalid" });
  // إصلاح N-04 (مراجعة v2.0): تبديل هوية E2EE قرار حسّاس — يتطلب تأكيد كلمة المرور
  // ورفع token_version (يُبطِل كل الجلسات الأخرى فورًا) لمنع الانحراف الصامت برمز مسروق
  if (typeof oldPassword !== "string" || !oldPassword) return res.status(400).json({ error: "password confirmation required" });
  const row = stmts.findUserByUsername.get(req.user.username);
  const ok = await bcrypt.compare(oldPassword, row.password_hash);
  if (!ok) return res.status(401).json({ error: "wrong password" });
  let address;
  try { address = deriveAddress(publicKey); } catch { return res.status(400).json({ error: "invalid public key" }); }
  const holder = stmts.findUserByAddress.get(address);
  if (holder && holder.id !== req.user.id) return res.status(409).json({ error: "public key already registered" });
  stmts.updatePublicKey.run(publicKey, address, req.user.id);
  stmts.bumpTokenVersion.run(req.user.id);
  res.json({ ok: true, relogin: true, address });
});

router.post("/change-password", authRequired, async (req, res) => {
  const { oldPassword, newPassword } = req.body || {};
  if (typeof oldPassword !== "string" || typeof newPassword !== "string") return res.status(400).json({ error: "invalid" });
  if (newPassword.length < 6 || newPassword.length > 72) return res.status(400).json({ error: "bad password" });
  const row = stmts.findUserByUsername.get(req.user.username);
  const ok = await bcrypt.compare(oldPassword, row.password_hash);
  if (!ok) return res.status(401).json({ error: "wrong password" });
  stmts.updatePassword.run(await bcrypt.hash(newPassword, 10), req.user.id);
  stmts.bumpTokenVersion.run(req.user.id);
  // إصلاح H-05: إبطال كل الجلسات القديمة فورًا — يتضمن الرمز الحالي نفسه
  res.json({ ok: true, relogin: true });
});

// ===== Key Backup =====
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

// ===== التقنية 5: MFA (TOTP — RFC 6238) =====
// التفعيل يتطلب تأكيد كلمة المرور + رمز TOTP من التطبيق قبل السريان.
const MFA_RECOVERY_COUNT = 8;

function generateRecoveryCodes() {
  const codes = [];
  for (let i = 0; i < MFA_RECOVERY_COUNT; i++) {
    const h = crypto.randomBytes(5).toString("hex").toUpperCase(); // 10 خانات
    codes.push(h.slice(0, 5) + "-" + h.slice(5));
  }
  return codes;
}

router.get("/mfa/status", authRequired, (req, res) => {
  const mfa = stmts.getMfa.get(req.user.id);
  res.json({ enabled: !!(mfa && mfa.enabled) });
});

// خطوة 1: توليد سر معلق + رابط otpauth + صورة QR (يتطلب كلمة المرور)
router.post("/mfa/setup", authRequired, async (req, res) => {
  const { password } = req.body || {};
  if (typeof password !== "string") return res.status(400).json({ error: "invalid payload" });
  const row = stmts.findUserByUsername.get(req.user.username);
  if (!row || !(await bcrypt.compare(password, row.password_hash))) {
    return res.status(401).json({ error: "wrong password" });
  }
  const existing = stmts.getMfa.get(req.user.id);
  if (existing && existing.enabled) return res.status(409).json({ error: "mfa already enabled" });

  const secret = totp.generateSecret();
  stmts.upsertMfa.run(req.user.id, secret, 0, existing?.recovery || null, Date.now());
  const otpauth_uri = totp.otpauthUri(req.user.username, secret);
  const qr = await QRCode.toDataURL(otpauth_uri, { margin: 1, width: 220 });
  res.json({ secret, otpauth_uri, qr });
});

// خطوة 2: تأكيد برمز من التطبيق → سريان الحماية + رموز استعادة تُعرض مرة واحدة
router.post("/mfa/enable", authRequired, async (req, res) => {
  const { token } = req.body || {};
  const mfa = stmts.getMfa.get(req.user.id);
  if (!mfa || mfa.enabled) return res.status(409).json({ error: "no pending setup" });
  if (!totp.totpVerify(String(token || ""), mfa.secret)) return res.status(401).json({ error: "wrong code" });

  const codes = generateRecoveryCodes();
  const hashes = [];
  for (const c of codes) hashes.push(await bcrypt.hash(c, 10));
  stmts.upsertMfa.run(req.user.id, mfa.secret, 1, JSON.stringify(hashes), Date.now());
  res.json({ ok: true, recoveryCodes: codes });
});

router.post("/mfa/disable", authRequired, async (req, res) => {
  const { password, code } = req.body || {};
  if (typeof password !== "string" || typeof code !== "string") return res.status(400).json({ error: "invalid payload" });
  const row = stmts.findUserByUsername.get(req.user.username);
  if (!row || !(await bcrypt.compare(password, row.password_hash))) {
    return res.status(401).json({ error: "wrong password" });
  }
  const mfa = stmts.getMfa.get(req.user.id);
  if (!mfa) return res.status(404).json({ error: "mfa not set" });
  const okTotp = mfa.enabled ? totp.totpVerify(code, mfa.secret) : false;
  const okRecovery = mfa.recovery
    ? (await (async () => {
        for (const h of JSON.parse(mfa.recovery)) {
          if (h && await bcrypt.compare(code.trim().toUpperCase(), h)) return true;
        }
        return false;
      })())
    : false;
  if (!okTotp && !okRecovery && mfa.enabled) return res.status(401).json({ error: "wrong code" });
  stmts.deleteMfa.run(req.user.id);
  res.json({ ok: true });
});

module.exports = { router, verifyToken, JWT_SECRET, authRequired };
