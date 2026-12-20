"use strict";
/* ============================================================
   W3: غلاف مفاتيح المجموعات المربوط بالسياق gk2 (CR-010 + مراجعة Gemini)
   على WebCrypto الحقيقي (node 24 globalThis.crypto):
   1) غلاف بسياق يفك بالسياق المطابق حصرًا — تبديل محادثة/إصدار/عضو يكسر البصمة.
   2) gk2 بلا سياق يُرفض فورًا.
   3) الأغلفة القديمة بلا بادئة تبقى مقروءة (توافق خلفي كامل مع القصص القديمة).
   4) غلاف مجموعة لا يصلح قصةً ولا العكس (سياق مختلف = بصمة مختلفة).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const YijCrypto = require("../../app/crypto.js");

// مفاتيح ECDH P-256 حقيقية (نفس منحنى المستودع)
async function genPair() {
  const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey"]);
  const priv = YijCrypto.b64(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  const pub = YijCrypto.b64(await crypto.subtle.exportKey("raw", kp.publicKey));
  return { priv, pub };
}

test("gk2: السياق المطابق يفك، والتبديل بين محادثة/إصدار/عضو يكسر البصمة", async () => {
  const owner = await genPair();
  const member = await genPair();
  const gk = await YijCrypto.generateGroupKey();
  const aad = YijCrypto.groupKeyAAD(7, 3, owner.pub, member.pub);
  const wrapped = await YijCrypto.wrapGroupKeyForMember(gk, owner.priv, member.pub, aad);
  assert.match(wrapped.wrapped_key, /^gk2:/, "البادئة gk2 على الحمولة نفسها");
  const unwrapped = await YijCrypto.unwrapGroupKey(wrapped, member.priv, owner.pub, aad);
  const raw = await YijCrypto.exportAesKey(unwrapped);
  const rawOrig = await YijCrypto.exportAesKey(gk);
  assert.equal(raw, rawOrig, "المفتاح يفك مطابقًا");
  // تبديل السياق = مرفوض
  for (const bad of [YijCrypto.groupKeyAAD(8, 3, owner.pub, member.pub), YijCrypto.groupKeyAAD(7, 4, owner.pub, member.pub), YijCrypto.groupKeyAAD(7, 3, member.pub, owner.pub)]) {
    await assert.rejects(() => YijCrypto.unwrapGroupKey(wrapped, member.priv, owner.pub, bad), undefined, "سياق مغاير");
  }
  // gk2 بلا سياق إطلاقًا = مرفوض
  await assert.rejects(() => YijCrypto.unwrapGroupKey(wrapped, member.priv, owner.pub), /gk2 wrap requires AAD/, "بلا سياق مرفوض");
});

test("التوافق الخلفي: غلاف قديم بلا بادئة يفك بلا سياق", async () => {
  const owner = await genPair();
  const member = await genPair();
  const gk = await YijCrypto.generateGroupKey();
  const legacy = await YijCrypto.wrapGroupKeyForMember(gk, owner.priv, member.pub); // بلا aad
  assert.doesNotMatch(legacy.wrapped_key, /^gk2:/, "بلا بادئة");
  const unwrapped = await YijCrypto.unwrapGroupKey(legacy, member.priv, owner.pub);
  assert.equal(await YijCrypto.exportAesKey(unwrapped), await YijCrypto.exportAesKey(gk));
});

test("غلاف مجموعة لا يصلح قصةً ولا العكس (عزل الغرض)", async () => {
  const a = await genPair();
  const b = await genPair();
  const key = await YijCrypto.generateGroupKey();
  const groupWrap = await YijCrypto.wrapGroupKeyForMember(key, a.priv, b.pub, YijCrypto.groupKeyAAD(5, 2, a.pub, b.pub));
  const storyAad = YijCrypto.groupKeyAAD("story", "", a.pub, b.pub);
  await assert.rejects(() => YijCrypto.unwrapGroupKey(groupWrap, b.priv, a.pub, storyAad), undefined, "غلاف مجموعة بسياق قصة مرفوض");
  const storyWrap = await YijCrypto.wrapGroupKeyForMember(key, a.priv, b.pub, storyAad);
  await assert.rejects(() => YijCrypto.unwrapGroupKey(storyWrap, b.priv, a.pub, YijCrypto.groupKeyAAD(5, 2, a.pub, b.pub)), undefined, "غلاف قصة بسياق مجموعة مرفوض");
  const okKey = await YijCrypto.unwrapGroupKey(storyWrap, b.priv, a.pub, storyAad);
  assert.equal(await YijCrypto.exportAesKey(okKey), await YijCrypto.exportAesKey(key), "القصة تفك بسياقها");
});
