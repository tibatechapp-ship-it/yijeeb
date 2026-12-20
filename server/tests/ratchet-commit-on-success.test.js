"use strict";
/* P0 (مراجعة 2026-12-20): ratchetDecrypt بنظام commit-on-success — فشل وسم الفك
   لا يلوث الحالة. كان skipMessageKeys وdhRatchet يعدلان st قبل التحقق من وسم
   AES-GCM رغم تعهد التعليق، فرسالة مزوّرة بترويسة مفتاح مهاجم كانت تدمر الجلسة
   ثم تفشل الرسالة الحقيقية أيضًا. هذان الاختباران يفشلان على الكود القديم. */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");

// shim localStorage (Map-backed) قبل تحميل الوحدة — نفس نمط ratchet.test.js
const store = new Map();
if (typeof globalThis.localStorage === "undefined" || !globalThis.localStorage) {
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
    key: (i) => [...store.keys()][i] ?? null,
    get length() { return store.size; },
  };
}
const R = require("../../app/ratchet.js");

const AAD = "conv-1";
async function mkPair() {
  const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const pub = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey))));
  const priv = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey))));
  return { publicKey: pub, privateKey: priv };
}
async function sharedBits(privB64, pubB64) {
  return btoa(String.fromCharCode(...new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "ECDH", public: await crypto.subtle.importKey("raw", Uint8Array.from(atob(pubB64), (c) => c.charCodeAt(0)), { name: "ECDH", namedCurve: "P-256" }, false, []) },
      await crypto.subtle.importKey("pkcs8", Uint8Array.from(atob(privB64), (c) => c.charCodeAt(0)), { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]),
      256
    )
  )));
}

describe("ratchetDecrypt — الفشل لا يعدل الحالة (commit-on-success)", () => {
  test("رسالة مزوّرة بترويسة مهاجم ترمي ولا تلوث الحالة، والحقيقية تفك بعدها", async () => {
    const A = await mkPair(), B = await mkPair(), M = await mkPair(); // M مهاجم
    const sk = await sharedBits(A.privateKey, B.publicKey);
    const alice = await R.initInitiator(sk, B.publicKey);
    const bob = await R.initResponder(sk, B);
    const wire = await R.ratchetEncrypt(alice, "thread-a", "مرحبا", AAD);
    const before = JSON.stringify(bob);
    // ترويسة مزوّرة بمفتاح المهاجم: مسار skipMessageKeys وdhRatchet ينفذ كاملًا
    // (ECDH ينجح لأن المفتاح نقطة صحيحة) ثم يفشل وسم الفك — بالسلوك القديم
    // كانت الحالة تُفسد هنا (CKr متقدم وDHr لمفتاح المهاجم)
    const badRh = { dh: M.publicKey, n: 0, pn: 0 };
    await assert.rejects(() => R.ratchetDecrypt(bob, "thread-a", badRh, wire.ct, wire.iv, AAD));
    assert.equal(JSON.stringify(bob), before, "الحالة تعدلت رغم فشل الفك");
    // الحقيقة تفك بعدها: لا تسممية ولا مفاتيح متخطاة مهلورة
    const pt = await R.ratchetDecrypt(bob, "thread-a", wire.rh, wire.ct, wire.iv, AAD);
    assert.equal(pt, "مرحبا");
  });

  test("نص معدّل يرمي ويحفظ الحالة أيضًا — لا تعبير في مسار السلسلة نفسها", async () => {
    const A = await mkPair(), B = await mkPair();
    const sk = await sharedBits(A.privateKey, B.publicKey);
    const alice = await R.initInitiator(sk, B.publicKey);
    const bob = await R.initResponder(sk, B);
    const wire = await R.ratchetEncrypt(alice, "thread-a", "سر", AAD);
    const before = JSON.stringify(bob);
    const fake = Buffer.from(atob(wire.ct));
    fake[fake.length - 1] ^= 0x01; // عبث بآخر بايت من النص المعتم — وسم GCM يفشل
    const badCt = btoa(String.fromCharCode(...fake));
    await assert.rejects(() => R.ratchetDecrypt(bob, "thread-a", wire.rh, badCt, wire.iv, AAD));
    assert.equal(JSON.stringify(bob), before, "الحالة تعدلت عند فشل الوسم");
    assert.equal(await R.ratchetDecrypt(bob, "thread-a", wire.rh, wire.ct, wire.iv, AAD), "سر");
  });
});
