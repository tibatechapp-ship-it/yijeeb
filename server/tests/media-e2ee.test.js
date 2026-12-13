"use strict";
/* ============================================================
   اختبارات التقنية 4: تشفير الوسائط E2EE (Encoded Transform)
   مفاتيح حتمية من سر ECDH حقيقي، فصل اتجاهين، دورة تشفير/فك
   تحفظ البيانات والبيانات الوصفية، عبث = فشل، IV فريد لكل إطار.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");

const YijCrypto = require("../../app/crypto.js");
const YijMedia = require("../../app/media-e2ee.js");

const b64 = (buf) => Buffer.from(buf).toString("base64");

async function genKeypair() {
  const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"]);
  return {
    privateKey: b64(await crypto.subtle.exportKey("pkcs8", kp.privateKey)),
    publicKey: b64(await crypto.subtle.exportKey("raw", kp.publicKey)),
  };
}
function frame(bytes, extra = {}) {
  return { data: new Uint8Array(bytes).buffer, timestamp: 12345678, type: "key", ...extra };
}

/* ============ 1) مشتق السر الخام ومفاتيح الاتجاهين ============ */
test("ECDH الخام: الطرفان يشتقان نفس السر (أساس التشفير المتبادل)", async () => {
  const alice = await genKeypair();
  const bob = await genKeypair();
  const s1 = await YijCrypto.deriveSharedBits(alice.privateKey, bob.publicKey);
  const s2 = await YijCrypto.deriveSharedBits(bob.privateKey, alice.publicKey);
  assert.equal(s1, s2);
  globalThis.__shared = s1;
});

test("deriveKeys: حتمي — وفصل الأدوار سلوكيًا، والطرفان يتفقان", async () => {
  const k1 = await YijMedia.deriveKeys(globalThis.__shared);
  const k2 = await YijMedia.deriveKeys(globalThis.__shared);

  // الحتمية سلوكيًا: تشفير بمفتاح p1 (الاشتقاق الأول) يُفك بقرينه من اشتقاق مستقل k2
  const p1 = YijMedia.createMediaE2EE({ role: "caller", keys: k1 });
  const q = YijMedia.createMediaE2EE({ role: "callee", keys: k2 });
  const payload = new Uint8Array(128).fill(9);
  const e1 = await p1.encryptFrame({ data: payload.slice().buffer, timestamp: 1 });
  const d1 = await q.decryptFrame(e1); // مفتاح استقبال المستقبل = مفتاح إرسال المتصل عبر اشتقاقين مستقلين
  assert.deepEqual(new Uint8Array(d1.data), payload);

  // فصل الأدوار سلوكيًا: مفتاح الاستقبال لا يفك ما أُرسل بمفتاح الإرسال لنفس المثيل
  await assert.rejects(() => p1.decryptFrame(e1), "مفتاها الاتجاهين مستقلان");
  assert.throws(() => YijMedia.createMediaE2EE({ role: "spy", keys: k1 }));
});

/* ============ 2) دورة الإطار ============ */
test("دورة كاملة: إرسال المتصل → استقبال المستقبل يحفظ البيانات والبيانات الوصفية", async () => {
  const keys = await YijMedia.deriveKeys(globalThis.__shared);
  const caller = YijMedia.createMediaE2EE({ role: "caller", keys });
  const callee = YijMedia.createMediaE2EE({ role: "callee", keys });

  const payload = crypto.getRandomValues(new Uint8Array(1500)); // إطار MP4 مفترض
  const f = frame(payload, { timestamp: 987654321, type: "delta" });
  const encrypted = await caller.encryptFrame(f);

  assert.notDeepEqual(new Uint8Array(encrypted.data), payload, "الإطار المشفر ≠ الأصل (لا نص صريح)");
  assert.equal(encrypted.timestamp, 987654321, "البيانات الوصفية محفوظة");
  assert.equal(encrypted.type, "delta");

  const decrypted = await callee.decryptFrame(encrypted);
  assert.deepEqual(new Uint8Array(decrypted.data), payload, "الاستقبال يعيد البايتات الأصلية");
  assert.equal(decrypted.timestamp, 987654321);
});

test("الاتجاه العكسي: إرسال المستقبل → استقبال المتصل", async () => {
  const keys = await YijMedia.deriveKeys(globalThis.__shared);
  const caller = YijMedia.createMediaE2EE({ role: "caller", keys });
  const callee = YijMedia.createMediaE2EE({ role: "callee", keys });
  const payload = crypto.getRandomValues(new Uint8Array(320));
  const enc2 = await callee.encryptFrame(frame(payload));
  const dec2 = await caller.decryptFrame(enc2);
  assert.deepEqual(new Uint8Array(dec2.data), payload);
});

test("العبث والاتجاه الخطأ: فك فاشل صريح", async () => {
  const keys = await YijMedia.deriveKeys(globalThis.__shared);
  const caller = YijMedia.createMediaE2EE({ role: "caller", keys });
  const callee = YijMedia.createMediaE2EE({ role: "callee", keys });

  const encrypted = await caller.encryptFrame(frame(new Uint8Array(64).fill(7)));
  // عبث بايت في منتصف الحمولة
  const tamperedBytes = new Uint8Array(encrypted.data);
  tamperedBytes[30] ^= 0xff;
  await assert.rejects(() => callee.decryptFrame({ ...encrypted, data: tamperedBytes.buffer }));
  // قطع الرأس (بلا IV)
  await assert.rejects(() => callee.decryptFrame({ ...encrypted, data: new Uint8Array(8).buffer }));
  // فك بمفتاح الاتجاه الخطأ (المتصل يستقبل ما أرسله هو)
  await assert.rejects(() => caller.decryptFrame(encrypted));
});

test("الـ IV فريد عبر 200 إطار متتالٍ (شرط GCM للسلامة)", async () => {
  const keys = await YijMedia.deriveKeys(globalThis.__shared);
  const caller = YijMedia.createMediaE2EE({ role: "caller", keys });
  const ivs = new Set();
  for (let i = 0; i < 200; i++) {
    const e = await caller.encryptFrame(frame(new Uint8Array(16).fill(i & 0xff)));
    ivs.add(Buffer.from(new Uint8Array(e.data).slice(0, 12)).toString("hex"));
  }
  assert.equal(ivs.size, 200, "200 إطار → 200 IV مختلف");
});

test("الدور الواحد: مفتاها إرسال/استقبال لكل طرف مختلفان سلوكيًا — وسر مختلف = لا فك", async () => {
  const keys = await YijMedia.deriveKeys(globalThis.__shared);
  const caller = YijMedia.createMediaE2EE({ role: "caller", keys });
  const callee = YijMedia.createMediaE2EE({ role: "callee", keys });
  const enc3 = await caller.encryptFrame({ data: new Uint8Array(48).fill(3).buffer, timestamp: 5 });
  const dec3 = await callee.decryptFrame(enc3);
  assert.deepEqual(new Uint8Array(dec3.data), new Uint8Array(48).fill(3));
  // فصل الأدوار سلوكيًا: مفتاح إرسال المستقبل لا يفك إطار المتصل (≠ مفتاح الاستقبال)
  const buf = new Uint8Array(enc3.data);
  await assert.rejects(() => crypto.subtle.decrypt(
    { name: "AES-GCM", iv: buf.slice(0, 12) }, callee.sendKey, buf.slice(12)
  ), "مفتاها الإرسال والاستقبال مستقلان");
  // وسيط باع سرًا مختلفًا → لا يفك شيئًا
  const otherKeys = await YijMedia.deriveKeys(b64(crypto.getRandomValues(new Uint8Array(32))));
  const intruder = YijMedia.createMediaE2EE({ role: "callee", keys: otherKeys });
  await assert.rejects(() => intruder.decryptFrame(enc3), "الوسيط لا يملك المفتاح");
});
