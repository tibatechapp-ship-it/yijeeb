"use strict";
/* ============================================================
   M0.3 — اختبارات الغلاف الهجين pqw1 (X25519 + ML-KEM-768)
   1) عقد الغلاف: الأبعاد والبنية (ct للـKEM = 1088 بايت — FIPS 203)
   2) الدورة الكاملة: ختم/فتح يعيدان النص، واستقلال الأغلفة
   3) رفض العبث — كل تحكم يثبت أن العيب القديم كان ممكنًا بغلاف بسيط بلا ربط
   4) التوافق بين التنفيذين: @noble/post-quantum (مسار الويب) × node:crypto الأصلي
   5) الأداء والحجم — الأرقام تُوثق في ADR-002
   ملاحظة: يتطلب ML-KEM أصليًا (Node ≥ 24 / OpenSSL ≥ 3.5) — تُتخطى دون دعم.
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const cryptoNode = require("node:crypto");
const gw = require("../giftwrap-pq");
const pq = require("../pq");
const nobleKem = require("@noble/post-quantum/ml-kem.js");

const HAS_PQ = pq.pqSupported();
const suite = HAS_PQ ? describe : describe.skip;
const PT = Buffer.from("رسالة سرية داخل الحاوية المشفرة — اختبار غلاف pqw1 الهجين", "utf8");

async function seal(b) { return (await gw.sealPqw1({ recipient: b, plaintext: PT })).envelope; }
function open(b, env) { return gw.openPqw1({ recipient: b, envelope: env }); }

suite("M0.3: عقد الغلاف pqw1", () => {
  test("أبعاد الحزمة: X25519 خام 32 بايت وML-KEM خام 1184 بايت", () => {
    const b = gw.createPqBundle();
    assert.equal(b.x25519PubRaw.length, 32, "طول المفتاح العام الخام X25519");
    assert.equal(b.mlkemPubRaw.length, 1184, "طول المفتاح العام الخام ML-KEM-768");
  });

  test("بنية الغلاف: 6 مقاطع ببادئة pqw1 وct للـKEM = 1088 بايت", async () => {
    const env = await seal(gw.createPqBundle());
    const parts = env.split(":");
    assert.equal(parts[0], "pqw1", "البادئة الصيغية");
    assert.equal(parts.length, 6, "عدد المقاطع");
    assert.equal(Buffer.from(parts[2], "base64url").length, gw.KEM_CT_LEN, "حجم نص KEM المعتم");
    assert.ok(env.length > 1200 && env.length < 3600, "الحجم ضمن السقف المعلن (سقف ~3.6KB)");
  });
});

suite("M0.3: الدورة الكاملة", () => {
  test("الختم والفتح يعيدان النص الأصلي حرفيًا", async () => {
    const b = gw.createPqBundle();
    assert.ok(Buffer.compare(await open(b, await seal(b)), PT) === 0);
  });

  test("ختمان مستقلان = غلافان مختلفان (مفتاح مؤقت + nonce عشوائيان)", async () => {
    const b = gw.createPqBundle();
    assert.notEqual(await seal(b), await seal(b), "لا غلافين متطابقين لنفس النص");
  });
});

suite("M0.3: رفض العبث — تحكمات إيجابية", () => {
  test("عبث بايت في نص AES = رفض فك", async () => {
    const b = gw.createPqBundle();
    const parts = (await seal(b)).split(":");
    const ct = Buffer.from(parts[4], "base64url"); ct[0] ^= 1;
    parts[4] = ct.toString("base64url");
    await assert.rejects(() => open(b, parts.join(":")), /رفض/);
  });

  test("عبث بايت في نص معتم KEM = رفض (الرفض الضمني يغير السر فيفشل GCM)", async () => {
    const b = gw.createPqBundle();
    const parts = (await seal(b)).split(":");
    const kem = Buffer.from(parts[2], "base64url"); kem[7] ^= 1;
    parts[2] = kem.toString("base64url");
    await assert.rejects(() => open(b, parts.join(":")), /رفض/);
  });

  test("تعويض kemCt بتغليف سليم آخر (مختلف) = رفض — الساق الكمي تحميل فعلي لا شكلي", async () => {
    const b = gw.createPqBundle();
    const a = (await seal(b)).split(":");
    const second = (await seal(b)).split(":");
    a[2] = second[2]; // نص KEM سليم من تغليف مستقل — ليس تغليف هذه الجلسة
    await assert.rejects(() => open(b, a.join(":")), /رفض/);
  });

  test("تبديل المفتاح المؤقت بمفتاح سليم آخر = رفض (AAD يربط الترويسة)", async () => {
    const b = gw.createPqBundle();
    const parts = (await seal(b)).split(":");
    const spki2 = cryptoNode.generateKeyPairSync("x25519").publicKey.export({ format: "der", type: "spki" });
    parts[1] = Buffer.from(spki2.subarray(spki2.length - 32)).toString("base64url");
    await assert.rejects(() => open(b, parts.join(":")), /رفض/);
  });

  test("ترويسة KEM مبتورة = رفض طولي قبل أي تشفير", async () => {
    const b = gw.createPqBundle();
    const parts = (await seal(b)).split(":");
    parts[2] = Buffer.from(parts[2], "base64url").subarray(0, 1000).toString("base64url");
    await assert.rejects(() => open(b, parts.join(":")), /مبتور/);
  });

  test("مستقبل مغاير يفتح غلافًا ليس له = رفض", async () => {
    const b = gw.createPqBundle();
    const other = gw.createPqBundle();
    const env = await seal(b);
    await assert.rejects(() => open(other, env), /رفض/);
  });

  test("بادئة صيغة غريبة = رفض صريح", async () => {
    const b = gw.createPqBundle();
    const env = (await seal(b)).replace("pqw1", "gwxx");
    await assert.rejects(() => open(b, env), /ليس pqw1/);
  });

  test("نص فارغ داخل الغلاف = رفض عند الختم", async () => {
    const b = gw.createPqBundle();
    await assert.rejects(() => gw.sealPqw1({ recipient: b, plaintext: Buffer.alloc(0) }), /فارغ/);
  });
});

suite("M0.3: التوافق بين التنفيذين — @noble/post-quantum كمحاكاة مسار الويب", () => {
  test("اتجاه أ: ختم بمكتبة الويب يُفتح على node:crypto الأصلي عبر الغلاف نفسه", async () => {
    const b = gw.createPqBundle();
    const nobleSeal = async (pubRaw) => {
      const r = nobleKem.ml_kem768.encapsulate(new Uint8Array(pubRaw));
      return { ss: Buffer.from(r.sharedSecret), ct: Buffer.from(r.cipherText) };
    };
    const { envelope } = await gw.sealPqw1({ recipient: b, plaintext: PT, kemSealFn: nobleSeal });
    const opened = await gw.openPqw1({ recipient: b, envelope });
    assert.ok(Buffer.compare(opened, PT) === 0,
      "غلاف مختوم بالمكتبة المفتوحة يفتح أصليًا — نفس العقد والصيغة");
  });

  test("اتجاه ب: تغليف node:crypto الأصلي يُفك عند مكتبة الويب بسر متطابق", async () => {
    const nk = nobleKem.ml_kem768.keygen();
    const nodeEnc = await pq.mlKemEncapsulate(gw.pqDerFromRaw(Buffer.from(nk.publicKey)));
    const ssNoble = nobleKem.ml_kem768.decapsulate(new Uint8Array(nodeEnc.ct), new Uint8Array(Buffer.from(nk.secretKey)));
    assert.ok(Buffer.compare(Buffer.from(ssNoble), nodeEnc.ss) === 0,
      "سر التغليف الأصلي = سر فك المكتبة — توافق ثنائي الاتجاه");
  });
});

suite("M0.3: الأداء والحجم (تقرير ADR-002)", () => {
  test("قياس مقاس: ختم وفتح ضمن السقف المعلن وحجم تحت 3.6KB", async () => {
    const r = await gw.benchmarkPqw1(40);
    console.log(`[ADR-002] pqw1: seal=${r.sealMsAvg}ms open=${r.openMsAvg}ms size=${r.envelopeBytes}B (n=${r.iters})`);
    assert.ok(r.sealMsAvg < 60, `الختم ${r.sealMsAvg}ms تحت السقف 60ms`);
    assert.ok(r.openMsAvg < 40, `الفتح ${r.openMsAvg}ms تحت السقف 40ms`);
    assert.ok(r.envelopeBytes < 3600, `الحجم ${r.envelopeBytes}B تحت السقف`);
  });
});
