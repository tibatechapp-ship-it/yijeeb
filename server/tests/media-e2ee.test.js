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

/* ============ درس المراجعة 2026-12-16: مفاتيح وسائط لكل مكالمة ============ */
// سر ECDH بمفاتيح ثابتة يتكرر عبر المكالمات — nonce من الطرفين يدخل الملح
// فمكالمة ثانية بنفس السر تحمل مفاتيح مختلفة: إطار مكالمة أولى لا يُفك في الثانية.
const HEX = (b) => [...crypto.getRandomValues(new Uint8Array(b))].map((x) => x.toString(16).padStart(2, "0")).join("");

test("مفاتيح لكل مكالمة: نفس السر + nonces مختلفة → إطار المكالمة الأولى لا يُفك في الثانية", async () => {
  const call1 = { caller: HEX(32), callee: HEX(32) };
  const call2 = { caller: HEX(32), callee: HEX(32) };
  const k1 = await YijMedia.deriveKeys(globalThis.__shared, { callerNonce: call1.caller, calleeNonce: call1.callee });
  const c1 = YijMedia.createMediaE2EE({ role: "caller", keys: k1 });
  const payload = crypto.getRandomValues(new Uint8Array(100));
  const enc = await c1.encryptFrame({ data: payload.slice().buffer, timestamp: 1 });
  // الطرفان نفسهما في مكالمة ثانية (نفس السر الخام) بمفاتيح المكالمة الثانية
  const k2 = await YijMedia.deriveKeys(globalThis.__shared, { callerNonce: call2.caller, calleeNonce: call2.callee });
  const c2 = YijMedia.createMediaE2EE({ role: "callee", keys: k2 });
  await assert.rejects(() => c2.decryptFrame(enc), "إطار مكالمة أولى لا يُفك بمفاتيح مكالمة ثانية");
});

test("الطرفان بنفس nonce المكالمة يتفقان على المفاتيح — بالدورين معًا ودور المتصل محفوظ", async () => {
  const nC = HEX(32), nE = HEX(32);
  const kCaller = await YijMedia.deriveKeys(globalThis.__shared, { callerNonce: nC, calleeNonce: nE });
  const kCallee = await YijMedia.deriveKeys(globalThis.__shared, { callerNonce: nC, calleeNonce: nE });
  const caller = YijMedia.createMediaE2EE({ role: "caller", keys: kCaller });
  const callee = YijMedia.createMediaE2EE({ role: "callee", keys: kCallee });
  const payload = crypto.getRandomValues(new Uint8Array(80));
  const enc = await caller.encryptFrame({ data: payload.slice().buffer, timestamp: 2 });
  const dec = await callee.decryptFrame(enc);
  assert.deepEqual(new Uint8Array(dec.data), payload, "المكالمة نفسها: مفاتيح الطرفين متطابقة");
});

test("الاتجاه العكسي داخل المكالمة يعمل (b2a) — والغائبان nonces يعيدان سلوك v1 حرفيًا", async () => {
  const nC = HEX(32), nE = HEX(32);
  const kCaller = await YijMedia.deriveKeys(globalThis.__shared, { callerNonce: nC, calleeNonce: nE });
  const kCallee = await YijMedia.deriveKeys(globalThis.__shared, { callerNonce: nC, calleeNonce: nE });
  const caller = YijMedia.createMediaE2EE({ role: "caller", keys: kCaller });
  const callee = YijMedia.createMediaE2EE({ role: "callee", keys: kCallee });
  const payload = crypto.getRandomValues(new Uint8Array(60));
  const up = await callee.encryptFrame({ data: payload.slice().buffer, timestamp: 3 });
  const down = await caller.decryptFrame(up);
  assert.deepEqual(new Uint8Array(down.data), payload, "b2a داخل المكالمة نفسها سليم");
  // توافق قديم: بلا nonces → نفس مفاتيح v1 سلوكيًا (تشفير يُفك عبر اشتقاقين مستقلين)
  const legacy1 = await YijMedia.deriveKeys(globalThis.__shared, {});
  const legacy2 = await YijMedia.deriveKeys(globalThis.__shared);
  const l1 = YijMedia.createMediaE2EE({ role: "caller", keys: legacy1 });
  const l2 = YijMedia.createMediaE2EE({ role: "callee", keys: legacy2 });
  const encL = await l1.encryptFrame({ data: payload.slice().buffer, timestamp: 4 });
  const decL = await l2.decryptFrame(encL);
  assert.deepEqual(new Uint8Array(decL.data), payload, "بلا nonces = سلوك v1 القديم");
});

test("nonce حاضر لكنه فاسد ⇒ رمي (fail-closed) — والغياب وحده هو التوافق القديم المشروع", async () => {
  const nC = HEX(32), nE = HEX(32);
  // درس المراجعة 2026-12-19: القيمة المشوهة لا مرسل مشروعًا لها — العميل الجديد يرسل
  // hex-64 دائمًا (newMediaNonce) والقديم لا يرسل شيئًا؛ فالعبث/الخلل كان يخفض الملح
  // صامتًا إلى فارغ = مفاتيح v1 ثابتة عبر المكالمات. العقد الجديد: رمي.
  await assert.rejects(
    () => YijMedia.deriveKeys(globalThis.__shared, { callerNonce: "zz-not-hex", calleeNonce: nE }),
    /رفض الخفض الصامت/, "nonce فاسد حاضر ⇒ رمي لا خفض صامت إلى v1"
  );
  await assert.rejects(
    () => YijMedia.deriveKeys(globalThis.__shared, { callerNonce: nC, calleeNonce: "abc" }),
    "nonce قصير فاسد ⇒ رمي كذلك"
  );
  // الغياب (null/undefined) وحده = توافق قديم: مفاتيح v1 حرفيًا على الجانبين
  const legacy1 = await YijMedia.deriveKeys(globalThis.__shared, { callerNonce: null, calleeNonce: null });
  const legacy2 = await YijMedia.deriveKeys(globalThis.__shared);
  const l1 = YijMedia.createMediaE2EE({ role: "caller", keys: legacy1 });
  const l2 = YijMedia.createMediaE2EE({ role: "callee", keys: legacy2 });
  const payload = crypto.getRandomValues(new Uint8Array(40));
  const encL = await l1.encryptFrame({ data: payload.slice().buffer, timestamp: 5 });
  const decL = await l2.decryptFrame(encL);
  assert.deepEqual(new Uint8Array(decL.data), payload, "غياب الاثنين = سلوك v1 القديم");
  assert.equal(legacy1.perCallKeys, false, "علم perCallKeys=false صادق في المسار القديم");
  // مفاتيح كوعد (مسار المكالمة الحي) — أول إطار ينتظر الحسم ويُفك عند القرين
  const keysP = Promise.resolve(await YijMedia.deriveKeys(globalThis.__shared, { callerNonce: nC, calleeNonce: nE }));
  const pCaller = YijMedia.createMediaE2EE({ role: "caller", keys: keysP });
  const pCallee = YijMedia.createMediaE2EE({ role: "callee", keys: Promise.resolve(await YijMedia.deriveKeys(globalThis.__shared, { callerNonce: nC, calleeNonce: nE })) });
  const encP = await pCaller.encryptFrame({ data: payload.slice().buffer, timestamp: 6 });
  const decP = await pCallee.decryptFrame(encP);
  assert.deepEqual(new Uint8Array(decP.data), payload, "وعد المفاتيح يحسم قبل أول إطار");
});

test("nonce واحد صالح والآخر غائب = توافق قديم متفق عليه من الطرفين (v1) — بلا رمي", async () => {
  // متصل جديد × مستقبل قديم (قبل 2026-12-16): كل جانب يرى nonce صالحًا واحدًا وقرينه
  // غائبًا ⇒ ملح فارغ على الجانبين ⇒ مفاتيح v1 متطابقة — التوافق الموثق لا ينكسر.
  const nC = HEX(32);
  const kCaller = await YijMedia.deriveKeys(globalThis.__shared, { callerNonce: nC, calleeNonce: null });
  const kCallee = await YijMedia.deriveKeys(globalThis.__shared, { callerNonce: null, calleeNonce: nC });
  assert.equal(kCaller.perCallKeys, false, "الحالة المختلطة ليست مفاتيح لكل مكالمة");
  assert.equal(kCallee.perCallKeys, false);
  const c = YijMedia.createMediaE2EE({ role: "caller", keys: kCaller });
  const e = YijMedia.createMediaE2EE({ role: "callee", keys: kCallee });
  const payload = crypto.getRandomValues(new Uint8Array(48));
  const enc = await c.encryptFrame({ data: payload.slice().buffer, timestamp: 7 });
  const dec = await e.decryptFrame(enc);
  assert.deepEqual(new Uint8Array(dec.data), payload, "الطرفان يتفقان على v1 في الحالة المختلطة");
});

test("علم perCallKeys معلن: صادق حصرًا عند حضور nonces صالحة من الطرفين", async () => {
  const nC = HEX(32), nE = HEX(32);
  const perCall = await YijMedia.deriveKeys(globalThis.__shared, { callerNonce: nC, calleeNonce: nE });
  assert.equal(perCall.perCallKeys, true, "الطرفان حاضران صالحان ⇒ مفاتيح لكل مكالمة");
  const legacy = await YijMedia.deriveKeys(globalThis.__shared);
  assert.equal(legacy.perCallKeys, false, "بلا nonces ⇒ v1 معلنًا");
});

/* ============ درس المراجعة 2026-12-17: شارة صادقة — supported/attach ============ */
test("supported: false بلا createEncodedStreams — لا ادعاء دعم ScriptTransform بلا ربط فعلي", () => {
  // كان يعيد true على RTCRtpScriptTransform بينما attach لا يربكه — فتظهر شارة E2EE بلا إطار مشفر
  assert.equal(YijMedia.supported({ getSenders: () => [{}], getReceivers: () => [] }), false);
  assert.equal(YijMedia.supported({ getSenders: () => [], getReceivers: () => [] }), false);
  assert.equal(YijMedia.supported(null), false);
});
test("supported: true فقط عند نقطة قابلة للربط فعلًا", () => {
  assert.equal(YijMedia.supported({ getSenders: () => [{ createEncodedStreams() {} }], getReceivers: () => [] }), true);
  assert.equal(YijMedia.supported({ getSenders: () => [], getReceivers: () => [{ createEncodedStreams() {} }] }), true);
});
test("attach: يعيد عدد النقاط المربوطة — صفر بلا دعم (ويعمل بمتصفح بلا TransformStream حقيقي)", () => {
  const fake = { getSenders: () => [{}], getReceivers: () => [{}] };
  assert.equal(YijMedia.attach(fake, null), 0);
});
test("attach: كل نقطة تُربط بمجري مستقل — مساران (صوت+فيديو) لا يتقاسمان TransformStream", async () => {
  // كان TransformStream واحدًا مشتركًا: المسار الثاني يقفل الكتابة (WritableStream is locked)
  const mkEp = () => {
    const ts = new TransformStream();
    return { createEncodedStreams: () => ({ readable: ts.readable, writable: ts.writable }) };
  };
  const pc = { getSenders: () => [mkEp(), mkEp()], getReceivers: () => [mkEp()] };
  const e2ee = {
    encryptFrame: async (c) => c,
    decryptFrame: async (c) => c,
  };
  const wired = YijMedia.attach(pc, e2ee);
  assert.equal(wired, 3, "مسارا الإرسال + مسار الاستقبال — كلها رُبطت بلا استثناء");
});
