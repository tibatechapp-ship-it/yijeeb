"use strict";
/* ============================================================
   اختبار F5-ت9-ب (وحدوي): تغليف مفتاح الرسالة لكل جهاز —
   الحاوية تبقى v:2 (نافذة توافق) وحقل d يُلحق داخل النص المشفر.
   دورة حقيقية: رتشة بين هويتين + مفاتيح أجهزة حقيقية لطرفين،
   كل جهاز يفك تغليفته الخاصة بلا مساس بسلاسل الرتشة، والمسار
   القديم (بدون d) يفك بالسلسلة — إثبات نافذة التوافق من الاتجاهين.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const YijCrypto = require("../../app/crypto.js");
const YijRatchet = require("../../app/ratchet.js");
const YijFanout = require("../../app/fanout.js");

test("attach/find/cap/invalid — عقود الحاوية الأساسية", () => {
  const base = { v: 2, w: { t: "thread-a", rh: { dh: "x", pn: 0, n: 0 }, ct: "CT", iv: "IV" } };
  const entries = [
    { did: "device-aaaa-1", wk: "W".repeat(100), iv: "I".repeat(16), spk: "S".repeat(120) },
    { did: "device-aaaa-2", wk: "W".repeat(100), iv: "I".repeat(16), spk: "S".repeat(120) },
  ];
  const c = YijFanout.attach(base, entries);
  // ثابت نافذة التوافق: الشرط الذي يقرأ به العميل القديم الحاوية ما زال صادقًا
  assert.equal(c.v, 2);
  assert.ok(c.w && c.w.rh);
  assert.equal(c.w.t, "thread-a");
  assert.equal(c.w.dv, YijFanout.FANOUT_VERSION);
  assert.equal(c.d.length, 2);
  assert.equal(YijFanout.findEntry(c, "device-aaaa-1").did, "device-aaaa-1");
  assert.equal(YijFanout.findEntry(c, "device-aaaa-2").did, "device-aaaa-2");
  assert.equal(YijFanout.findEntry(c, "device-zzzz-9"), null);

  // سقف التغليفات
  const many = [];
  for (let i = 0; i < 30; i++) {
    many.push({ did: "device-bbbb-" + String(i).padStart(3, "0"), wk: "W".repeat(100), iv: "I".repeat(16), spk: "S".repeat(120) });
  }
  const capped = YijFanout.attach(base, many);
  assert.equal(capped.d.length, YijFanout.MAX_DEVICE_ENTRIES);

  // العناصر التالفة تُسقط صامتًا
  const dirty = [
    null,
    { did: "short", wk: "W".repeat(100), iv: "I".repeat(16), spk: "S".repeat(120) },
    { did: "device-cccc-1", wk: "", iv: "I".repeat(16), spk: "S".repeat(120) },
    entries[0],
  ];
  const clean = YijFanout.attach(base, dirty);
  assert.equal(clean.d.length, 1);
  assert.equal(clean.d[0].did, "device-aaaa-1");

  // بلا عناصر صالحة: الحاوية كما هي بلا d إطلاقًا
  assert.ok(!("d" in YijFanout.attach(base, [])));
  assert.ok(!("d" in YijFanout.attach(base, [null, { did: "x" }])));
  // حاوية تالفة → كما هي
  assert.equal(YijFanout.attach(null, entries), null);
  assert.equal(YijFanout.attach({ v: 3, w: {} }, entries).v, 3);
});

test("دورة حقيقية: كل جهاز يفك تغليفته، والمسار القديم يفك بالسلسلة", async () => {
  // هويتا الطرفين (حساب)
  const alice = await YijCrypto.genKeypair();
  const bob = await YijCrypto.genKeypair();
  // جهاز المرسل وأجهزة المستقبل (مفاتيح أجهزة حقيقية مستقلة عن الهوية)
  const aliceDev = await YijCrypto.genKeypair();
  const bobDev1 = await YijCrypto.genKeypair();
  const bobDev2 = await YijCrypto.genKeypair();

  // رتشة: أليس تُبادر بوب
  const sk = await YijCrypto.deriveSharedBits(alice.privateKey, bob.publicKey);
  const st = await YijRatchet.initInitiator(sk, bob.publicKey);
  const CONV = "77";
  const plaintext = YijCrypto.padToBucket(JSON.stringify({ k: "text", x: "مرحابة ت9-ب", f: 1 }), YijCrypto.PADDING_BUCKETS, 0).container;
  const wire = await YijRatchet.ratchetEncrypt(st, "alice-dev", plaintext, CONV);
  const base = { v: 2, w: { t: wire.t, rh: wire.rh, ct: wire.ct, iv: wire.iv } };

  // تغليف mk لكل جهاز: ECDH(جهاز المرسل، جهاز المستهدف) — جلسة مستقلة لكل جهاز
  const targets = [
    { id: "bob-device-1", pk: bobDev1.publicKey },
    { id: "bob-device-2", pk: bobDev2.publicKey },
  ];
  const entries = [];
  for (const t of targets) {
    const wrapped = await YijCrypto.wrapForDevice(aliceDev.privateKey, aliceDev.publicKey, t.pk, wire.mk);
    const e = YijFanout.buildEntry(t, wrapped);
    assert.ok(e, "بناء عنصر صالح لكل هدف");
    entries.push(e);
  }
  const container = YijFanout.attach(base, entries);
  assert.ok(Array.isArray(container.d) && container.d.length === 2);

  // جهاز بوب الأول: يفك تغليفته الخاصة ثم يفك الرسالة بمفتاح الرسالة المستلم
  {
    const entry = YijFanout.findEntry(container, "bob-device-1");
    const mk1 = await YijCrypto.unwrapFromDevice(
      { wrapped_key: entry.wk, iv: entry.iv, sender_public_key: entry.spk }, bobDev1.privateKey
    );
    assert.equal(mk1, wire.mk, "مفتاح الرسالة المستلم مطابق للمرسل");
    const pt = await YijRatchet.decryptWithStoredMk(mk1, container.w.ct, container.w.iv, CONV, container.w.rh);
    const env = JSON.parse(YijCrypto.unpadFromBucket(pt));
    assert.equal(env.x, "مرحابة ت9-ب");
  }
  // جهاز بوب الثاني: نفس الدورة بمفتاحه هو — جلسة مستقلة تمامًا
  {
    const entry = YijFanout.findEntry(container, "bob-device-2");
    const mk2 = await YijCrypto.unwrapFromDevice(
      { wrapped_key: entry.wk, iv: entry.iv, sender_public_key: entry.spk }, bobDev2.privateKey
    );
    const pt = await YijRatchet.decryptWithStoredMk(mk2, container.w.ct, container.w.iv, CONV, container.w.rh);
    const env = JSON.parse(YijCrypto.unpadFromBucket(pt));
    assert.equal(env.x, "مرحابة ت9-ب");
  }

  // نافذة التوافق — الاتجاه الآخر: عميل قائم بلا فهم لحقل d يفك بالسلسلة القديمة
  {
    const responder = await YijRatchet.initResponder(sk, bob);
    const pt = await YijRatchet.ratchetDecrypt(responder, wire.t, wire.rh, wire.ct, wire.iv, CONV, {});
    const env = JSON.parse(YijCrypto.unpadFromBucket(pt));
    assert.equal(env.x, "مرحابة ت9-ب");
  }

  // جهاز لا يملك تغليفة (لم يسجل وقت الإرسال) يسقط للمسار القديم — findEntry يعيد null
  assert.equal(YijFanout.findEntry(container, "bob-device-3"), null);
});
