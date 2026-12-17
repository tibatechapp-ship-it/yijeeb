"use strict";
/* ============================================================
   X3DH (ADR-006) — اختبار متجهات كامل عبر وحدة الرتشة والكريبتو:
   1) البادئ والمستجيب يشتقان SK متطابقًا (مع/بدون OPK).
   2) أول رسالة تُنشئ السلاسل ويفكها المستجيب (initInitiator بـ SPK_B / initResponder بـ SPK keypair).
   3) توقيع SPK صحيح يمرّ — توقيع مزيّف أو مفتاح خارج المنحنى يُرفض.
   4) OPK مختلفة = SK مختلف (الاستهلاك مرة واحدة حقيقي وليس تجميلًا).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const R = require("../../app/ratchet.js");
const C = require("../../app/crypto.js");
const { verifyEcdsaP256Raw, rawP256KeyObject, isValidP256PublicKey } = require("../address.js");

const AAD = "conv-x";

test("X3DH مع OPK: SK متطابقة بين البادئ والمستجيب", async () => {
  const ikA = await C.genKeypair();
  const ikB = await C.genKeypair();
  const spkB = await C.genKeypair();
  const opkB = await C.genKeypair();
  const ekA = await C.genKeypair();
  const skInit = await R.x3dhInitiator({
    ikPriv: ikA.privateKey, ikPeerPub: ikB.publicKey,
    ekPriv: ekA.privateKey, spkPeerPub: spkB.publicKey, opkPeerPub: opkB.publicKey,
  });
  const skResp = await R.x3dhResponder({
    spkPriv: spkB.privateKey, ikPriv: ikB.privateKey,
    ikPeerPub: ikA.publicKey, ekPeerPub: ekA.publicKey, opkPriv: opkB.privateKey,
  });
  assert.equal(skInit, skResp, "SK واحد من أربعة أزواج DH");
  assert.ok(skInit.length >= 40, "SK بصيغة b64 بطول 32 بايت");
});

test("X3DH بدون OPK (ذخيرة نفدت): SK متطابقة أيضًا ومختلفة عن المسار الرباعي", async () => {
  const ikA = await C.genKeypair();
  const ikB = await C.genKeypair();
  const spkB = await C.genKeypair();
  const ekA = await C.genKeypair();
  const sk3 = await R.x3dhInitiator({
    ikPriv: ikA.privateKey, ikPeerPub: ikB.publicKey,
    ekPriv: ekA.privateKey, spkPeerPub: spkB.publicKey,
  });
  const sk3b = await R.x3dhResponder({
    spkPriv: spkB.privateKey, ikPriv: ikB.privateKey,
    ikPeerPub: ikA.publicKey, ekPeerPub: ekA.publicKey,
  });
  assert.equal(sk3, sk3b);
  // نفس المفاتيح مع OPK عشوائية تعطي SK مختلفة — إثبات أن OPK تدخل الاشتقاق فعليًا
  const opkB = await C.genKeypair();
  const sk4 = await R.x3dhInitiator({
    ikPriv: ikA.privateKey, ikPeerPub: ikB.publicKey,
    ekPriv: ekA.privateKey, spkPeerPub: spkB.publicKey, opkPeerPub: opkB.publicKey,
  });
  assert.notEqual(sk3, sk4, "OPK مختلفة ⇒ سر مختلف");
});

test("تدفق كامل: تأسيس X3DH ثم رتشة كاملة من أول رسالة إلى دولة التدوير", async () => {
  const ikA = await C.genKeypair();
  const ikB = await C.genKeypair();
  const spkB = await C.genKeypair();
  const opkB = await C.genKeypair();
  const ekA = await C.genKeypair();
  const sk = await R.x3dhInitiator({
    ikPriv: ikA.privateKey, ikPeerPub: ikB.publicKey,
    ekPriv: ekA.privateKey, spkPeerPub: spkB.publicKey, opkPeerPub: opkB.publicKey,
  });
  // البادئ: DHr = SPK_B (المواصفة) — والمستجيب: DHs = SPK keypair
  const alice = await R.initInitiator(sk, spkB.publicKey);
  const bob = await R.initResponder(sk, { publicKey: spkB.publicKey, privateKey: spkB.privateKey });
  const m1 = await R.ratchetEncrypt(alice, "tA", "سلفة موقعة", AAD);
  assert.equal(await R.ratchetDecrypt(bob, "tA", m1.rh, m1.ct, m1.iv, AAD), "سلفة موقعة");
  // رد المستجيب يفعّل dhRatchet — السلسلة مستمرة كما في Signal
  const m2 = await R.ratchetEncrypt(bob, "tB", "ردّت", AAD);
  assert.equal(await R.ratchetDecrypt(alice, "tA", m2.rh, m2.ct, m2.iv, AAD), "ردّت");
  const m3 = await R.ratchetEncrypt(alice, "tA", "تدوير تام", AAD);
  assert.equal(await R.ratchetDecrypt(bob, "tA", m3.rh, m3.ct, m3.iv, AAD), "تدوير تام");
});

test("تحقق توقيع SPK: العميل يتحقق قبل الاستخدام والخادم يتحقق عند الرفع", async () => {
  const sg = await C.genEcdsaKeypair();
  const spk = await C.genKeypair();
  const sig = await C.signEcdsaRaw(sg.priv, C.unb64(spk.publicKey));
  // تحقق العميل
  assert.equal(await C.verifyEcdsaRaw(sg.pub, sig, C.unb64(spk.publicKey)), true, "توقيع سليم يمر");
  // تحقق الخادم (ieee-p1363 على node:crypto)
  assert.equal(verifyEcdsaP256Raw(sg.pub, sig, Buffer.from(spk.publicKey, "base64")), true, "الخادم يطابق العميل");
  // توقيع مزيّف (رسالة مختلفة) يُرفض لدى الطرفين
  const other = await C.genKeypair();
  const fake = await C.signEcdsaRaw(sg.priv, C.unb64(other.publicKey));
  assert.equal(await C.verifyEcdsaRaw(sg.pub, fake, C.unb64(spk.publicKey)), false);
  assert.equal(verifyEcdsaP256Raw(sg.pub, fake, Buffer.from(spk.publicKey, "base64")), false);
  // DER بدل raw (طول غير 64) يُرفض خادميًا
  const derSig = Buffer.from("30440220" + "11".repeat(32) + "0220" + "22".repeat(32), "hex");
  assert.equal(verifyEcdsaP256Raw(sg.pub, derSig.toString("base64"), Buffer.from(spk.publicKey, "base64")), false);
});

test("رفض نقاط خارج المنحنى (العميل والخادم نفس القاعدة)", () => {
  // نقطة سليمة من مفتاح حقيقي تمر
  const ok = C.genKeypair().then((kp) => {
    assert.equal(C.isValidP256Raw(kp.publicKey), true);
    assert.equal(isValidP256PublicKey(kp.publicKey), true);
    assert.ok(rawP256KeyObject(kp.publicKey), "KeyObject يُبنى من نقطة سليمة");
  });
  // نقطة خارج المنحنى: X سليم، Y غير محقق المعادلة
  const x = 0x0000000000000000000000000000000000000000000000000000000000000002n;
  const y = 1n;
  const bad = "04" + x.toString(16).padStart(64, "0") + y.toString(16).padStart(64, "0");
  const badB64 = Buffer.from(bad, "hex").toString("base64");
  assert.equal(C.isValidP256Raw(badB64), false, "العميل يرفض");
  assert.equal(isValidP256PublicKey(badB64), false, "الخادم يرفض");
  assert.equal(rawP256KeyObject(badB64), null, "لا KeyObject لنقطة غير سليمة");
  return ok;
});

test("kidFor حتمي وقصير وغير متصادم بين مفتاحين", async () => {
  const a = await C.genKeypair();
  const b = await C.genKeypair();
  const ka = await C.kidFor(a.publicKey);
  const kb = await C.kidFor(b.publicKey);
  assert.notEqual(ka, kb);
  assert.equal(await C.kidFor(a.publicKey), ka, "نفس المفتاح = نفس kid");
  assert.match(ka, /^[0-9a-f]{16}$/);
});
