"use strict";
/* ============================================================
   W3 (مراجعة Gemini 2026-12-21): منع إعادة استخدام رمز TOTP (RFC 6238 §5.2)
   1) النواة: verifyTotpStep تُعيد الخطوة المطابقة (عداد) أو null — بلا ساعة حائط
      في العقد نفسه (الحقن بعداد ثابت عبر توليد hotp يدوي).
   2) العقد الوظيفي: verifySecondFactor يقبل الرمز أول مرة ويسجل الخطوة، ثم يرفض
      الرمز نفسه وأي خطوة أقدم، ويقبل الخطوة التالية.
   3) المستخدم القديم (totp_last_step فارغ) لا يُسقط — أول دخول يبدأ التتبع.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-totp-reuse-"));
process.env.JWT_SECRET = "w3-totp-reuse-secret";
const auth = require("../auth.js");
const { stmts } = require("../db.js");

test("النواة: الخطوة المطابقة تُعاد والناقص/المشوه يُرفض", () => {
  const secret = "JBSWY3DPEHPK3PXP";
  // verifyTotpStep مقيّد بالزمن الحالي (النواة النقية verifyTotpAt هي المخصصة
  // للعدادات الثابتة في عقد totp-window) — الرمز يُولَّد لخطوة الوقت الحالية
  const nowStep = Math.floor(Date.now() / 30000);
  const code = auth.hotp(secret, nowStep);
  assert.equal(auth.verifyTotpStep(secret, code, 1), nowStep);
  assert.equal(auth.verifyTotpStep(secret, "12345", 1), null); // ليس 6 أرقام
  assert.equal(auth.verifyTotpStep(secret, "", 1), null);
});

test("العقد الوظيفي: قبول أول ثم رفض إعادة الاستخدام ثم قبول الخطوة التالية", () => {
  const hash = "$2a$04$" + "A".repeat(53); // bcrypt بنيوي (المقارنة تُختبر في مساراتها الأخرى)
  const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
  const r = stmts.insertUser.run("totouser", hash, "pub", "YJ-TOTP", "ar", Date.now());
  const uid = Number(r.lastInsertRowid);
  stmts.setTotpSecret.run(secret, uid);

  const row1 = stmts.findTotpById.get(uid);
  const nowStep = Math.floor(Date.now() / 30000);
  const codeNow = auth.hotp(secret, nowStep);
  // قبول أول — يسجل totp_last_step
  assert.equal(auth.verifySecondFactor(row1, codeNow), true, "الرمز الحقيقي يُقبل أول مرة");
  assert.equal(stmts.findTotpById.get(uid).totp_last_step, nowStep, "الخطوة سُجلت");

  // إعادة الاستخدام: نفس الرمز → مرفوض
  const row2 = stmts.findTotpById.get(uid);
  assert.equal(auth.verifySecondFactor(row2, codeNow), false, "نفس الرمز مرفوض فورًا");

  // خطوة أقدم (داخل نافذة ±1 زمنيًا) → مرفوض أيضًا
  const row3 = stmts.findTotpById.get(uid);
  const older = auth.hotp(secret, nowStep - 1);
  assert.equal(auth.verifySecondFactor(row3, older), false, "الرمز الأقدم مرفوض");

  // الخطوة التالية → مقبولة (محاكاة مرور 30 ثانية بتوليد رمز العداد التالي)
  const row4 = stmts.findTotpById.get(uid);
  const next = auth.hotp(secret, nowStep + 1);
  assert.equal(auth.verifySecondFactor(row4, next), true, "الخطوة التالية مقبولة");
});

test("المستخدم القديم (بلا totp_last_step) يبدأ التتبع من أول دخول", () => {
  const secret = "KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU";
  const hash = "$2a$04$" + "B".repeat(53);
  const r = stmts.insertUser.run("legacytotp", hash, "pub", "YJ-TOTP2", "ar", Date.now());
  const uid = Number(r.lastInsertRowid);
  stmts.setTotpSecret.run(secret, uid);
  const row = stmts.findTotpById.get(uid);
  assert.equal(row.totp_last_step, null, "قديم: بلا خطوة مسجلة");
  const code = auth.hotp(secret, Math.floor(Date.now() / 30000));
  assert.equal(auth.verifySecondFactor(row, code), true);
  assert.ok(stmts.findTotpById.get(uid).totp_last_step != null, "بدأ التتبع");
});
