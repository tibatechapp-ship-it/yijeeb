"use strict";
/* ============================================================
   اختبارات التقنية 5: MFA / TOTP (الموجودة في الأساس — P0-2)
   تغطية مضافة فوق auth.test.js: نواقل RFC 4226/6238 على نفس خوارزمية
   الخادم، نافذة ±1، رمز الاستعادة يُستهلك مرة واحدة ويرفض الإعادة،
   إبطال الجلسات عند التفعيل، وإلغاء 2FA يتطلب كلمة مرور + عامل ثانٍ.
   ============================================================ */
const test = require("node:test");
const { validPubKey } = require("./helpers/valid-key");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");

const PORT = 3272;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-mfa-test-"));
const SERVER = path.join(__dirname, "..", "server.js");
let child = null;
let logs = "";

function wait(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function waitHealth() {
  for (let i = 0; i < 80; i++) {
    try {
      const r = await fetch(BASE + "/health");
      if (r.ok) return;
    } catch { /* لم يبدأ بعد */ }
    await wait(100);
  }
  throw new Error("server did not start\n" + logs);
}

async function api(p, { method = "POST", token = null, body = null } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const r = await fetch(BASE + p, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const data = await r.json().catch(() => ({}));
  return { status: r.status, data };
}

/* TOTP محلي — نفس خوارزمية auth.js بالضبط (HMAC-SHA1، قطع ديناميكي، mod 10^6) */
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32dec(s) {
  const x = String(s).replace(/=+$/, "").toUpperCase().replace(/\s/g, "");
  let bits = 0, val = 0; const out = [];
  for (const c of x) {
    const i = B32.indexOf(c);
    if (i < 0) throw new Error("bad b32");
    val = (val << 5) | i; bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function hotp(secretBase32, counter) {
  const key = b32dec(secretBase32);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac("sha1", key).update(buf).digest();
  const o = h[h.length - 1] & 0x0f;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}
function totp(secret, offset = 0) {
  return hotp(secret, Math.floor(Date.now() / 30000) + offset);
}

/* ---------- 1) نواقل RFC الرسمية على نفس الخوارزمية ---------- */
// RFC 4226 Appendix D — السر ASCII "12345678901234567890" = base32:
const RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const RFC_HOTP = [755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489];
test("HOTP: نواقل RFC 4226 Appendix D (العدادات 0-9) — نفس خوارزمية الخادم", () => {
  RFC_HOTP.forEach((expected, counter) => {
    assert.equal(hotp(RFC_SECRET, counter), String(expected), "counter=" + counter);
  });
});
test("TOTP: نواقل RFC 6238 (SHA1) — 6 أرقام من قيم 8 أرقام الرسمية", () => {
  const cases = [
    [59, "287082"],          // 94287082
    [1111111109, "081804"],  // 07081804
    [1111111111, "050471"],  // 14050471
    [1234567890, "005924"],  // 89005924
    [2000000000, "279037"],  // 69279037
  ];
  for (const [tSec, code] of cases) {
    assert.equal(hotp(RFC_SECRET, Math.floor(tSec / 30)), code, `t=${tSec}`);
  }
});
test("b32dec: يبطّل الأحرف الصغيرة وفراغات التجميل، ويرفض غير base32", () => {
  assert.deepEqual(b32dec("gezd gnbv"), b32dec("GEZDGNBV"));
  assert.throws(() => b32dec("01!@#"));
});

/* ---------- 2) تدفق HTTP كامل على خادم حقيقي ---------- */
const PW = "mfa-live-pass-1";
let token = "", secret = "", recovery = [];

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "mfa-test-secret-123", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
});

test("التسجيل ثم إعداد 2FA: سر + رابط otpauth مرمّز", async () => {
  const reg = await api("/api/auth/register", { body: { username: "mfa_user", password: PW, publicKey: validPubKey(), locale: "ar" } });
  assert.equal(reg.status, 200, JSON.stringify(reg.data));
  assert.equal(reg.data.user.totp_enabled, false);
  token = reg.data.token;

  const st0 = await api("/api/auth/2fa/setup", { method: "POST", token, body: { password: PW } }); // v4-ع2: التفعيل بكلمة مرور
  assert.equal(st0.status, 200);
  assert.match(st0.data.secret, /^[A-Z2-7]+$/);
  assert.ok(st0.data.otpauth_url.startsWith("otpauth://totp/Yijeeb%3Amfa_user?"), st0.data.otpauth_url);
  assert.ok(st0.data.otpauth_url.includes("secret=" + st0.data.secret));
  secret = st0.data.secret;
});

test("التفعيل برمز خاطئ يُرفض، وبالرمز الصحيح يولّد 8 رموز استعادة", async () => {
  const bad = await api("/api/auth/2fa/verify", { token, body: { code: "000000" } });
  assert.equal(bad.status, 401);
  assert.equal(bad.data.error, "invalid 2fa code");

  const en = await api("/api/auth/2fa/verify", { token, body: { code: totp(secret) } });
  assert.equal(en.status, 200, JSON.stringify(en.data));
  assert.equal(en.data.recovery_codes.length, 8);
  recovery = en.data.recovery_codes;

  // التفعيل يرفع token_version — الرمز القديم يموت فورًا
  const oldMe = await api("/api/auth/me", { method: "GET", token });
  assert.equal(oldMe.status, 401, "الرمز السابق أُبطل بعد تفعيل 2FA");
});

test("الدخول بدون رمز → totp_required؛ برمز خاطئ → 401؛ برمز نافذة ±1 → نجاح", async () => {
  const noCode = await api("/api/auth/login", { body: { username: "mfa_user", password: PW } });
  assert.equal(noCode.status, 200);
  assert.equal(noCode.data.totp_required, true);
  assert.equal(noCode.data.user.totp_enabled, true);
  assert.ok(!noCode.data.token, "لا رمز جلسة بدون العامل الثاني");

  const wrong = await api("/api/auth/login", { body: { username: "mfa_user", password: PW, code: "999999" } });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.data.error, "invalid 2fa code");

  // KWAEN-4 (TEST-001): الرمز المجاور +1 حصرًا في هذا الاختبار HTTP — توليد رمز
  // −1 قبل الطلب ثم تجاوز حد الـ30ث بين التوليد والتحقق يخرجه من النافذة (عائم
  // زمني فشل مرة في CI على Node 26). +1 يصمد لتجاوز حد واحد بالضرورة لأن النافذة
  // ±1 تغطيه في العدّادين الممكنين. اتجاه −1 مغطى بعقد عدّادات ثابتة بلا ساعة
  // حائط في tests/totp-window.test.js.
  const prev = await api("/api/auth/login", { body: { username: "mfa_user", password: PW, code: totp(secret, 1) } });
  assert.equal(prev.status, 200, JSON.stringify(prev.data));
  assert.ok(prev.data.token, "دخول ناجح برمز النافذة المجاورة");
});

test("رمز الاستعادة يعمل مرة واحدة — الإعادة تُرفض", async () => {
  const l1 = await api("/api/auth/login", { body: { username: "mfa_user", password: PW } });
  assert.equal(l1.data.totp_required, true);
  const rec = await api("/api/auth/login", { body: { username: "mfa_user", password: PW, code: recovery[0] } });
  assert.equal(rec.status, 200, JSON.stringify(rec.data));
  const replay = await api("/api/auth/login", { body: { username: "mfa_user", password: PW, code: recovery[0] } });
  assert.equal(replay.status, 401, "رمز الاستعادة لا يعمل مرتين");
});

test("الإعداد الثاني مرفوض وهو مفعّل، والإلغاء يتطلب كلمة مرور + عامل ثانٍ", async () => {
  const setup2 = await api("/api/auth/2fa/setup", { method: "POST", token });
  assert.equal(setup2.status, 401); // الرمز القديم أُبطل — لا جلسة
  // دخول جديد للحصول على جلسة سارية — برمز استعادة (W3: TOTP خطواته صاعدة
  // داخل النافذة والاستدعاءات السابقة استهلكت 0/+1، والتالي خارج ±1 داخل الـ30ث)
  const relogin = await api("/api/auth/login", { body: { username: "mfa_user", password: PW, code: recovery[2] } });
  assert.equal(relogin.status, 200);
  token = relogin.data.token;

  const setup3 = await api("/api/auth/2fa/setup", { method: "POST", token });
  assert.equal(setup3.status, 400);
  assert.equal(setup3.data.error, "2FA already enabled");

  const badDisable = await api("/api/auth/2fa/disable", { token, body: { password: "WRONG", code: totp(secret) } });
  assert.equal(badDisable.status, 401);
  const noFactor = await api("/api/auth/2fa/disable", { token, body: { password: PW, code: "000000" } });
  assert.equal(noFactor.status, 401);
});

test("الإلغاء بكلمة المرور + رمز الاستعادة (العامل الثاني البديل) — ثم الدخول العادي يعمل", async () => {
  // رمز TOTP الحالي قد يكون على حافة النافذة — رمز الاستعادة أكثر حتمية هنا
  const dis = await api("/api/auth/2fa/disable", { token, body: { password: PW, code: recovery[1] } });
  assert.equal(dis.status, 200, JSON.stringify(dis.data));
  // الإلغاء يرفع token_version — الجلسة الحالية ماتت أيضًا
  const dead = await api("/api/auth/me", { method: "GET", token });
  assert.equal(dead.status, 401);

  const plain = await api("/api/auth/login", { body: { username: "mfa_user", password: PW } });
  assert.equal(plain.status, 200);
  assert.ok(plain.data.token, "بعد الإلغاء: دخول بكلمة المرور وحدها");
  assert.equal(plain.data.user.totp_enabled, false);
});

after(async () => {
  try { if (child) child.kill("SIGTERM"); } catch { /* — */ }
  await wait(300);
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* — */ }
});
