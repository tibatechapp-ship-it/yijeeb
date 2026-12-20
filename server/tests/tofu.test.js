"use strict";
/* ============================================================
   عقد الحارس العنواني الموحد YijTofu — KWAEN-4 الموجة الثانية
   (CR-002/CR-003/CR-013/AR-5)
   CR-013: الحارس السابق في app.js كان يستدعي deriveAddress (async)
   بلا await ⇒ مقارنة Promise===string ⇒ false دائمًا ⇒ «رفض شامل»
   يمنع لفّ مفاتيح المجموعات/القصص كليًا في المتصفح. الاختبارات
   الخادمية لم تلتقطه لأن الحارس عميل بحت. هذا العقد يثبت:
   1) المطابق يوثق، المخالف يرفض، الناقص يرفض (دلالة fail-closed).
   2) أي انزلاق مزامنة (إرجاع Promise مقارنةً بقيمة) يفشل هنا فورًا.
   الحارس يعمل في node وnode:sqlite متاح — deriveAddress الحقيقي
   من app/identity.js (نفس الخوارزمية المثبتة خادميًا في address.js).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const YijTofu = require("../../app/tofu.js");
const YijIdentity = require("../../app/identity.js");

const PK_A = Buffer.from("04" + "ab".repeat(64), "hex").toString("base64");
const PK_B = Buffer.from("04" + "cd".repeat(64), "hex").toString("base64");

async function status(pk, addr) {
  return YijTofu.peerKeyStatus(pk, addr, (x) => YijIdentity.deriveAddress(x));
}

test("الاشتقاق الحقيقي: مفتاح A يشتق عنوانه ويثق به (المسار السليم بعد CR-013)", async () => {
  const addr = await YijIdentity.deriveAddress(PK_A);
  assert.match(addr, /^YJ-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/);
  const st = await status(PK_A, addr);
  assert.equal(st.ok, true, st.reason);
  assert.equal(await YijTofu.shouldTrustPeer(PK_A, addr, (x) => YijIdentity.deriveAddress(x)), true);
});

test("استبدال خادمي: مفتاح B بعنوان A ⇒ رفض صريح (سيناريو CR-002)", async () => {
  const addrA = await YijIdentity.deriveAddress(PK_A);
  const st = await status(PK_B, addrA);
  assert.equal(st.ok, false);
  assert.equal(st.reason, "address derivation mismatch");
});

test("الناقص: بلا مفتاح أو بلا عنوان معلن ⇒ رفض fail-closed", async () => {
  const st1 = await status(null, "YJ-0000-0000-0000");
  assert.equal(st1.ok, false);
  const st2 = await status(PK_A, "");
  assert.equal(st2.ok, false);
  const st3 = await status(undefined, undefined);
  assert.equal(st3.ok, false);
});

test("مفتاح تالف يفشل في الاشتقاق ⇒ رفض مع سبب (لا رمى استثناء)", async () => {
  const st = await status("not-a-valid-key", "YJ-0000-0000-0000");
  assert.equal(st.ok, false);
  assert.match(st.reason, /deriveAddress failed|derivation mismatch/);
});

test("حارس CR-013: النتائج المنطقية صحيحة عبر الاشتقاق الحقيقي غير المتزامن", async () => {
  // الانزلاق الذي كسر الموجة الأولى: مقارنة داخلية بلا await تجعل المطابق يعيد
  // false — هذا العقد السلوكي (مطابق ⇒ true عبر deriveAddress الحقيقي async)
  // يفشل فورًا لو عاد الحارس لمقارنة Promise بقيمة.
  const addr = await YijIdentity.deriveAddress(PK_A);
  const ok = await YijTofu.shouldTrustPeer(PK_A, addr, (x) => YijIdentity.deriveAddress(x));
  assert.equal(typeof ok, "boolean");
  assert.equal(ok, true);
  const bad = await YijTofu.shouldTrustPeer(PK_B, addr, (x) => YijIdentity.deriveAddress(x));
  assert.equal(bad, false);
});

test("الحارس المحلي peerKeyVerified في app.js يطابق دلالة YijTofu (تحقق بنيوي)", () => {
  // يمنع عودة كود موازٍ للحارس خارج الوحدة الموحدة (AR-5: التكرار ×5)
  const fs = require("node:fs");
  const src = fs.readFileSync(require.resolve("../../app/app.js"), "utf8");
  assert.ok(src.includes("async function peerKeyVerified"), "الحارس async");
  assert.ok(src.includes("YijTofu.shouldTrustPeer"), "الحارس يفوض للوحدة الموحدة");
  assert.ok(!src.includes("YijIdentity.deriveAddress(publicKey) === "), "لا مقارنة مزامنة عائدة");
  assert.ok((src.match(/await peerKeyVerified\(/g) || []).length >= 6,
    "كل مواضع اللفّ والفتح تستخدم await (المواضع الخمسة + TOFU عند فتح DM)");
});

test("وحدة YijTofu مسجلة في index.html قبل app.js (ترتيب التحميل)", () => {
  const fs = require("node:fs");
  const html = fs.readFileSync(require.resolve("../../app/index.html"), "utf8");
  const tofuIdx = html.indexOf('src="/tofu.js');
  const appIdx = html.indexOf('src="/app.js');
  assert.ok(tofuIdx > -1, "وسم tofu.js موجود");
  assert.ok(appIdx > tofuIdx, "tofu.js يُحمَّل قبل app.js");
});
