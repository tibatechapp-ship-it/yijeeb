"use strict";
/* ============================================================
   اختبارات التقنية 3: رمز الأمان 5 كلمات (فكرة Logos) — مشتق من بصمة safetyNumber في الأساس
   القائمة: 256 كلمة عربية فريدة. الرمز: حتمي، متماثل للطرفين، 40-بت إنتروبيا (YJ-08),
   يكشف MITM (مفتاح وسيط = رمز مختلف)، ومبني على مفاتيح ECDH حقيقية.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");

const YijWords = require("../../app/words-ar.js");
const YijCrypto = require("../../app/crypto.js");

const b64 = (buf) => Buffer.from(buf).toString("base64");
async function genPub() {
  const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"]);
  return b64(await crypto.subtle.exportKey("raw", kp.publicKey));
}

/* ============ 1) قائمة الكلمات ============ */
test("القائمة: 256 كلمة فريدة، كلها قصيرة وغير فارغة", () => {
  assert.equal(YijWords.length, 256);
  assert.equal(new Set(YijWords).size, 256, "لا تكرار — التكرار يفسد المقارنة البصرية");
  for (const w of YijWords) {
    assert.equal(typeof w, "string");
    assert.ok(w.length >= 2 && w.length <= 8, "كلمة قصيرة: " + w);
  }
});

/* ============ 2) خصائص الرمز ============ */
test("الرمز: 5 كلمات كلها من القائمة — حتمي ومتماثل للطرفين (YJ-08: 40 بت)", async () => {
  const a = await genPub();
  const b = await genPub();
  const w1 = await YijCrypto.safetyWords(a, b);
  const w2 = await YijCrypto.safetyWords(a, b);
  const w3 = await YijCrypto.safetyWords(b, a); // ترتيب معكوس — نفس الرمز
  assert.equal(w1.length, 5);
  for (const w of w1) assert.ok(YijWords.includes(w), "كلمة من القائمة: " + w);
  assert.deepEqual(w1, w2);
  assert.deepEqual(w1, w3);
});

test("الرمز: رفض المعاملات المفقودة والقائمة غير المتاحة", async () => {
  const a = await genPub();
  await assert.rejects(() => YijCrypto.safetyWords(a, null));
  await assert.rejects(() => YijCrypto.safetyWords(null, a));
  await assert.rejects(() => YijCrypto.safetyWords(a, a, [])); // قائمة فارغة صريحة
});

/* ============ 3) كشف MITM — سيناريو حقيقي بمفاتيح ECDH ============ */
test("MITM: رمز أليس-بوب ≠ رمز أليس-الوسيط — الفرق يكشف الاعتراض", async () => {
  const alice = await genPub();
  const bob = await genPub();
  const mallory = await genPub();

  const safe = await YijCrypto.safetyWords(alice, bob);
  const mitm = await YijCrypto.safetyWords(alice, mallory);
  assert.notDeepEqual(safe, mitm, "وسيط بصمة مختلفة → رمز مختلف");

  // كل طرف يحسب الرمز نفسه في الاتصال السليم
  const fromBobSide = await YijCrypto.safetyWords(bob, alice);
  assert.deepEqual(safe, fromBobSide, "أليس وبوب يريان نفس الكلمات الثلاث");
});

test("التوزيع: مفاتيح متعددة تُنتج رموزًا متنوعة (لا ركود على كلمات قليلة)", async () => {
  const seen = new Set();
  for (let i = 0; i < 40; i++) {
    const a = await genPub();
    const b = await genPub();
    const w = await YijCrypto.safetyWords(a, b);
    seen.add(w.join("·"));
  }
  assert.ok(seen.size > 35, "رموز مختلفة: " + seen.size + "/40");
});
