"use strict";
/* ============================================================
   اختبارات G-1: الدخول عبر جوجل + الحفظ السحابي المشفر
   - وحدة التحقق من ID Token (RS256 مقابل JWKS حقني للاختبار):
     توقيع صالح · جمهور خاطئ · منتهٍ · توقيع فاسد · مُصدر خاطئ
     · alg غير RS256 · kid مجهول · بريد غير موثق.
   - تدفق الخادم: config · حساب جديد بطلب المفاتيح · دخول متكرر
     لنفس الحساب · الربط ببريد موثق · 2FA المفعلة تُطلب.
   - النسخة السحابية: حفظ/جلب/حذف لمربوطي جوجل، رفض لغير المربوط،
     رفض مغلّف تالف، ورفض تجاوز السقف.
   ============================================================ */
const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");

const CLIENT_ID = "test-client-id.apps.googleusercontent.com";
const PORT = 3255;
const BASE = `http://127.0.0.1:${PORT}`;

// البيئة قبل أول require — نفس نمط review-tyb6-12.test.js
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-google-test-"));
process.env.DATA_DIR = TMP;
process.env.JWT_SECRET = "google-test-secret-123";
process.env.AGENTS_ENABLED = "0";
process.env.ALERTS_ENABLED = "0";
process.env.GOOGLE_CLIENT_ID = CLIENT_ID;
process.env.PORT = String(PORT);

const google = require("../google.js");
const { verifyGoogleIdToken, __setJwksFetcher } = google;
const { generateTotpCode } = require("../auth.js");

/* ===== مفاتيح الاختبار: RSA للتوقيع + ECDH للمفتاح العام المسجل ===== */
const KP = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const PUB_JWK = { ...KP.publicKey.export({ format: "jwk" }), kid: "test-kid" };
const OTHER_KP = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
__setJwksFetcher(async () => [PUB_JWK]);

function ecPublicKeyB64() {
  return crypto.generateKeyPairSync("ec", { namedCurve: "P-256" })
    .publicKey.export({ format: "der", type: "spki" }).toString("base64");
}

function makeIdToken({
  iss = "https://accounts.google.com", aud = CLIENT_ID, sub = "g-sub-1",
  email = "g1@example.com", verified = true, expOffset = 3600,
  kid = "test-kid", alg = "RS256", signKey = KP.privateKey, iatOffset = 0,
} = {}) {
  const b64u = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const header = { alg, typ: "JWT" };
  if (kid) header.kid = kid;
  const payload = { iss, aud, sub, exp: now + expOffset, iat: now + iatOffset, name: "G One" };
  if (email) { payload.email = email; payload.email_verified = verified; }
  const data = b64u(header) + "." + b64u(payload);
  const sig = alg === "none" ? "" : crypto.sign("sha256", Buffer.from(data), signKey).toString("base64url");
  return data + "." + sig;
}

const api = async (p, { method = "GET", body, token } = {}) => {
  const res = await fetch(BASE + p, {
    method,
    headers: {
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: "Bearer " + token } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, data: await res.json().catch(() => null) };
};

const registerUser = async (username) => {
  const r = await api("/api/auth/register", {
    method: "POST",
    body: { username, password: "password-123", publicKey: ecPublicKeyB64(), locale: "ar" },
  });
  assert.equal(r.status, 200, "register " + username + " → " + JSON.stringify(r.data));
  return r.data;
};

let S = null;
before(async () => { S = require("../server.js"); });
after(async () => {
  try { if (S && S.io) S.io.close(); else if (S && S.server) S.server.close(); } catch { /* */ }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

describe("G-1 وحدة: تحقق ID Token (RS256/JWKS)", () => {
  test("رمز صالح يعيد الحمولة الصحيحة", async () => {
    const p = await verifyGoogleIdToken(makeIdToken({ sub: "abc" }), { clientId: CLIENT_ID, fetchJwks: async () => [PUB_JWK] });
    assert.equal(p.sub, "abc");
    assert.equal(p.aud, CLIENT_ID);
  });
  test("جمهور خاطئ يُرفض", async () => {
    await assert.rejects(
      () => verifyGoogleIdToken(makeIdToken({ aud: "other-client" }), { clientId: CLIENT_ID, fetchJwks: async () => [PUB_JWK] }),
      /bad_audience/
    );
  });
  test("رمز منتهٍ يُرفض", async () => {
    await assert.rejects(
      () => verifyGoogleIdToken(makeIdToken({ expOffset: -60 }), { clientId: CLIENT_ID, fetchJwks: async () => [PUB_JWK] }),
      /expired/
    );
  });
  // مراجعة 2026-12 (v4-و3): حد العمر — الرمز المسرَّب كان صالحًا لإعادة التشغيل حتى ساعة
  test("رمز أقدم من 10 دقائق يُرفض (stale_iat) والطازج ضمن النافذة يُقبل", async () => {
    await assert.rejects(
      () => verifyGoogleIdToken(makeIdToken({ iatOffset: -660 }), { clientId: CLIENT_ID, fetchJwks: async () => [PUB_JWK] }),
      /stale_iat/
    );
    await assert.doesNotReject(
      () => verifyGoogleIdToken(makeIdToken({ iatOffset: -300 }), { clientId: CLIENT_ID, fetchJwks: async () => [PUB_JWK] })
    );
  });
  test("توقيع بمفتاح آخر يُرفض", async () => {
    await assert.rejects(
      () => verifyGoogleIdToken(makeIdToken({ signKey: OTHER_KP.privateKey }), { clientId: CLIENT_ID, fetchJwks: async () => [PUB_JWK] }),
      /bad_signature/
    );
  });
  test("مُصدر أجنبي يُرفض", async () => {
    await assert.rejects(
      () => verifyGoogleIdToken(makeIdToken({ iss: "https://evil.example" }), { clientId: CLIENT_ID, fetchJwks: async () => [PUB_JWK] }),
      /bad_iss/
    );
  });
  test("alg=none يُرفض قبل أي لمس للمفاتيح", async () => {
    await assert.rejects(
      () => verifyGoogleIdToken(makeIdToken({ alg: "none" }), { clientId: CLIENT_ID, fetchJwks: async () => { throw new Error("must not fetch"); } }),
      /malformed|bad_alg/
    );
  });
  test("kid مجهول يُرفض", async () => {
    await assert.rejects(
      () => verifyGoogleIdToken(makeIdToken({ kid: "nope" }), { clientId: CLIENT_ID, fetchJwks: async () => [PUB_JWK] }),
      /unknown_kid/
    );
  });
  test("بريد غير موثق يُرفض", async () => {
    await assert.rejects(
      () => verifyGoogleIdToken(makeIdToken({ verified: false }), { clientId: CLIENT_ID, fetchJwks: async () => [PUB_JWK] }),
      /email_unverified/
    );
  });
});

describe("G-1 تدفق الخادم: الدخول والتسجيل عبر جوجل", () => {
  test("config يعيد التفعيل ومعرّف العميل", async () => {
    const r = await api("/api/auth/google/config");
    assert.equal(r.status, 200);
    assert.equal(r.data.enabled, true);
    assert.equal(r.data.clientId, CLIENT_ID);
  });
  test("حساب جديد: بلا مفتاح عام → needs_keys، ومعه → حساب + جلسة تعمل", async () => {
    const cred = makeIdToken({ sub: "sub-new-1", email: "new1@example.com" });
    let r = await api("/api/auth/google", { method: "POST", body: { credential: cred } });
    assert.equal(r.status, 200);
    assert.equal(r.data.needs_keys, true);
    r = await api("/api/auth/google", { method: "POST", body: { credential: cred, publicKey: ecPublicKeyB64(), locale: "ar" } });
    assert.equal(r.status, 200);
    assert.ok(r.data.token, "token issued");
    assert.equal(r.data.user.google_linked, true);
    assert.equal(r.data.user.google_email, "new1@example.com");
    const me = await api("/api/auth/me", { token: r.data.token });
    assert.equal(me.status, 200);
    assert.equal(me.data.user.id, r.data.user.id);
    // التسجيل عبر جوجل يولّد رمز استعادة؟ — لا، فالمفاتيح جديدة والاستعادة عبر النقل بين الأجهزة
    // الدخول المتكرر بنفس الهوية يعيد نفس الحساب (بلا حساب ثانٍ)
    const again = await api("/api/auth/google", { method: "POST", body: { credential: cred } });
    assert.equal(again.status, 200);
    assert.equal(again.data.user.id, r.data.user.id);
  });
  test("رمز فاسد يُرفض 401", async () => {
    const r = await api("/api/auth/google", { method: "POST", body: { credential: makeIdToken({ signKey: OTHER_KP.privateKey }) } });
    assert.equal(r.status, 401);
  });
  test("الربط ببريد موثق: حساب كلمة مرور يُربط ويدخل بنفس المعرف", async () => {
    const u = await registerUser("linker1");
    // نمنح الحساب بريدًا مباشرة (المستخدم قد يضيفه مستقبلًا عبر لوحة الأمان — هنا نثبت الفرض)
    const { db } = require("../db.js");
    db.prepare("UPDATE users SET email = ? WHERE username = ?").run("linker1@example.com", "linker1");
    const cred = makeIdToken({ sub: "sub-link-1", email: "linker1@example.com" });
    const r = await api("/api/auth/google", { method: "POST", body: { credential: cred } });
    assert.equal(r.status, 200);
    assert.ok(r.data.token);
    assert.equal(r.data.user.id, u.user.id, "نفس الحساب — لا حساب جديد");
    assert.equal(r.data.user.google_linked, true);
  });
  test("بريد غير موثق لا يربط حسابًا قائمًا", async () => {
    const u = await registerUser("linker2");
    const { db } = require("../db.js");
    db.prepare("UPDATE users SET email = ? WHERE username = ?").run("linker2@example.com", "linker2");
    const cred = makeIdToken({ sub: "sub-unv", email: "linker2@example.com", verified: false });
    const r = await api("/api/auth/google", { method: "POST", body: { credential: cred } });
    assert.equal(r.status, 401, "رمز ببريد غير موثق مرفوض بالتحقق");
    const byEmail = await api("/api/auth/me", { token: u.token });
    assert.equal(byEmail.data.user.google_linked, false, "لم يحدث أي ربط");
  });
  test("2FA المفعلة تُطلب قبل إصدار الجلسة عبر جوجل", async () => {
    const u = await registerUser("twofag");
    const { db } = require("../db.js");
    db.prepare("UPDATE users SET email = ? WHERE username = ?").run("twofag@example.com", "twofag");
    const setup = await api("/api/auth/2fa/setup", { method: "POST", token: u.token, body: { password: "password-123" } }); // v4-ع2
    assert.equal(setup.status, 200);
    const verify = await api("/api/auth/2fa/verify", { method: "POST", token: u.token, body: { code: generateTotpCode(setup.data.secret) } });
    assert.equal(verify.status, 200);
    const cred = makeIdToken({ sub: "sub-2fa", email: "twofag@example.com" });
    let r = await api("/api/auth/google", { method: "POST", body: { credential: cred } });
    assert.equal(r.status, 200);
    assert.equal(r.data.totp_required, true, "بلا رمز → طلب العامل الثاني");
    r = await api("/api/auth/google", { method: "POST", body: { credential: cred, code: generateTotpCode(setup.data.secret) } });
    assert.equal(r.status, 200);
    assert.ok(r.data.token, "بعد العامل الثاني → جلسة");
    assert.equal(r.data.user.id, u.user.id);
  });
  test("2FA عبر جوجل: نفس حارس /login — الخامسة تقفل والعاشرة تُمنع (429)", async () => {
    const u = await registerUser("twofalock");
    const { db } = require("../db.js");
    db.prepare("UPDATE users SET email = ? WHERE username = ?").run("twofalock@example.com", "twofalock");
    const setup = await api("/api/auth/2fa/setup", { method: "POST", token: u.token, body: { password: "password-123" } }); // v4-ع2
    const verify = await api("/api/auth/2fa/verify", { method: "POST", token: u.token, body: { code: generateTotpCode(setup.data.secret) } });
    assert.equal(verify.status, 200);
    // بذر أربع محاولات فاشلة مباشرة في الحارس — يثبت أن مسار جوجل يسلك الحارس نفسه
    // دون استنزاف ميزانية محاولات HTTP (محدد المعدل مشترك بين مسارات المصادقة)
    const MfaGuard = require("../mfa-guard.js");
    MfaGuard.reset(u.user.id);
    for (let i = 0; i < MfaGuard.MFA_MAX_ATTEMPTS - 1; i++) MfaGuard.recordFail(u.user.id);
    const cred = makeIdToken({ sub: "sub-2fa-lock", email: "twofalock@example.com" });
    let r = await api("/api/auth/google", { method: "POST", body: { credential: cred, code: "000000" } });
    assert.equal(r.status, 401, "المحاولة الخامسة الخاطئة تُسجل عبر مسار جوجل (401)");
    r = await api("/api/auth/google", { method: "POST", body: { credential: cred, code: "000000" } });
    assert.equal(r.status, 429, "ما بعدها يُمنع حتى التبريد — التخمين موقوف كمسار /login");
  });
});

describe("G-1 الحفظ السحابي المشفر", () => {
  // تدقيق التقرير الخارجي (P2): أطوال واقعية — ملح 16 بايت وIV-GCM 12 بايت حصرًا
  // (القيادة القديمة كانت ملح 4 بايت وIV بايتين — كانت تعبر مصادفةً قبل تحقق الأطوال)
  const blobOf = (over = {}) => ({
    format: "yijeeb-backup", v: 1,
    salt: Buffer.from("0123456789abcdef").toString("base64"),
    iv: Buffer.from("0123456789ab").toString("base64"),
    iterations: 600000, ciphertext: "Y0lQSEVS", ...over,
  });
  let gToken = null, pToken = null;
  before(async () => {
    const g = await api("/api/auth/google", {
      method: "POST",
      body: { credential: makeIdToken({ sub: "sub-cloud", email: "cloud@example.com" }), publicKey: ecPublicKeyB64() },
    });
    gToken = g.data.token;
    pToken = (await registerUser("plainuser")).token;
  });
  test("غير مربوط بجوجل → 403", async () => {
    const r = await api("/api/backup/cloud", { method: "POST", token: pToken, body: blobOf() });
    assert.equal(r.status, 403);
    assert.equal(r.data.error, "cloud_backup_requires_google");
  });
  test("مربوط بجوجل: حفظ ثم جلب بنفس المحتوى والطابع", async () => {
    const s = await api("/api/backup/cloud", { method: "POST", token: gToken, body: blobOf() });
    assert.equal(s.status, 200);
    assert.equal(s.data.ok, true);
    const g = await api("/api/backup/cloud", { token: gToken });
    assert.equal(g.status, 200);
    assert.equal(g.data.blob.ciphertext, "Y0lQSEVS");
    assert.equal(g.data.blob.iterations, 600000);
    assert.equal(g.data.updated_at, s.data.updated_at);
    // التحديث يعوّض النسخة (نسخة واحدة لكل مستخدم)
    await api("/api/backup/cloud", { method: "POST", token: gToken, body: blobOf({ ciphertext: "TmV3TG9hZA==" }) });
    const g2 = await api("/api/backup/cloud", { token: gToken });
    assert.equal(g2.data.blob.ciphertext, "TmV3TG9hZA==");
    assert.equal(g2.data.created_at, g.data.created_at, "تاريخ الإنشاء الأول محفوظ");
  });
  test("مغلّف تالف → 400", async () => {
    const r1 = await api("/api/backup/cloud", { method: "POST", token: gToken, body: { format: "other", v: 1 } });
    assert.equal(r1.status, 400);
    const r2 = await api("/api/backup/cloud", { method: "POST", token: gToken, body: blobOf({ iterations: 1000 }) });
    assert.equal(r2.status, 400);
  });
  test("سقف دورات PBKDF2 وأطوال الملح/IV (تدقيق التقرير الخارجي) → 400", async () => {
    // سقف أعلى للدورات — كانت قيمة شاذة جدًا تُقبل فتجعل الاستعادة غير عملية
    const rBig = await api("/api/backup/cloud", { method: "POST", token: gToken, body: blobOf({ iterations: 5000001 }) });
    assert.equal(rBig.status, 400);
    // ملح أقصر من 8 بايت
    const rSalt = await api("/api/backup/cloud", { method: "POST", token: gToken, body: blobOf({ salt: Buffer.from("sal").toString("base64") }) });
    assert.equal(rSalt.status, 400);
    // IV غير 12 بايت
    const rIv = await api("/api/backup/cloud", { method: "POST", token: gToken, body: blobOf({ iv: Buffer.from("0123456789").toString("base64") }) });
    assert.equal(rIv.status, 400);
    // غلاف v2 (عميل السحابة الفعلي يرسل v2 مع aad) يُقبل — إصلاح جانبي اكتشفه التدقيق
    const rV2 = await api("/api/backup/cloud", { method: "POST", token: gToken, body: blobOf({ v: 2, aad: "user" }) });
    assert.equal(rV2.status, 200);
    await api("/api/backup/cloud", { method: "DELETE", token: gToken }); // تنظيف قبل اختبارات لاحقة
  });
  test("تجاوز السقف → 413", async () => {
    const big = "x".repeat(6 * 1024 * 1024 + 64);
    const r = await api("/api/backup/cloud", { method: "POST", token: gToken, body: blobOf({ ciphertext: big }) });
    assert.equal(r.status, 413);
  });
  test("حذف ثم 404", async () => {
    const d = await api("/api/backup/cloud", { method: "DELETE", token: gToken });
    assert.equal(d.status, 200);
    const g = await api("/api/backup/cloud", { token: gToken });
    assert.equal(g.status, 404);
  });
});
