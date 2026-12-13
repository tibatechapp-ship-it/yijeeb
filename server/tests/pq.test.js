"use strict";
/* ============================================================
   اختبارات F5-ت10: أرضية ما بعد الكم — ML-KEM-768 + الدمج الهجين HKDF
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const pq = require("../pq.js");

const A32 = Buffer.alloc(32, 0x11);
const B32 = Buffer.alloc(32, 0x22);

describe("F5-ت10: علم الميزة معطل افتراضيًا", () => {
  test("pqEnabled تتبع PQ_ENABLED فقط", () => {
    const prev = process.env.PQ_ENABLED;
    delete process.env.PQ_ENABLED;
    assert.equal(pq.pqEnabled(), false, "معطل بلا المتغير");
    process.env.PQ_ENABLED = "0";
    assert.equal(pq.pqEnabled(), false, "صفر = معطل");
    process.env.PQ_ENABLED = "1";
    assert.equal(pq.pqEnabled(), true, "واحد = مفعل");
    if (prev === undefined) delete process.env.PQ_ENABLED; else process.env.PQ_ENABLED = prev;
  });
});

describe("F5-ت10: KEM أصلي ML-KEM-768", () => {
  test("أبعاد مطابقة لـ FIPS 203 (ct=1088 بايت، سر=32 بايت)", async () => {
    const kp = pq.mlKemKeypair();
    assert.ok(kp.publicKey.length > 1000, "مفتاح عام بديهي الحجم");
    assert.ok(kp.privateKey.length > 40, "مفتاح خاص بديهي الحجم");
    const { ss, ct } = await pq.mlKemEncapsulate(kp.publicKey);
    assert.equal(ct.length, 1088, "حجم النص المعتم ML-KEM-768");
    assert.equal(ss.length, 32, "طول السر المشترك");
  });

  test("تغليف/فتح دورة كاملة: السر نفسه لدى المالك", async () => {
    const kp = pq.mlKemKeypair();
    const { ss, ct } = await pq.mlKemEncapsulate(kp.publicKey);
    const ss2 = await pq.mlKemDecapsulate(kp.privateKey, ct);
    assert.ok(Buffer.compare(ss, ss2) === 0, "السران متطابقان");
  });

  test("تغليفان مستقلان = سران مختلفان (عشوائية التغليف)", async () => {
    const kp = pq.mlKemKeypair();
    const r1 = await pq.mlKemEncapsulate(kp.publicKey);
    const r2 = await pq.mlKemEncapsulate(kp.publicKey);
    assert.ok(Buffer.compare(r1.ss, r2.ss) !== 0);
    assert.ok(Buffer.compare(r1.ct, r2.ct) !== 0);
    // كلاهما يُفك إلى سرّه الصحيح عند المالك
    assert.ok(Buffer.compare(await pq.mlKemDecapsulate(kp.privateKey, r1.ct), r1.ss) === 0);
    assert.ok(Buffer.compare(await pq.mlKemDecapsulate(kp.privateKey, r2.ct), r2.ss) === 0);
  });

  test("مفتاح خاص خاطئ لا يعطي سر المرسل (رفض ضمني)", async () => {
    const kp1 = pq.mlKemKeypair();
    const kp2 = pq.mlKemKeypair();
    const { ss, ct } = await pq.mlKemEncapsulate(kp1.publicKey);
    const wrong = await pq.mlKemDecapsulate(kp2.privateKey, ct);
    assert.ok(Buffer.compare(ss, wrong) !== 0);
  });
});

describe("F5-ت10: الدمج الهجين HKDF", () => {
  test("حتمي وبطول 32 بايت", () => {
    const k1 = pq.hybridCombine(A32, B32);
    const k2 = pq.hybridCombine(A32, B32);
    assert.equal(k1.length, 32);
    assert.ok(Buffer.compare(k1, k2) === 0);
  });

  test("حساسية: شيفرة واحدة في أي سر تغيّر المفتاح", () => {
    const base = pq.hybridCombine(A32, B32);
    const a2 = Buffer.from(A32); a2[0] ^= 1;
    const b2 = Buffer.from(B32); b2[31] ^= 1;
    assert.ok(Buffer.compare(base, pq.hybridCombine(a2, B32)) !== 0, "تغيير ECDH مؤثر");
    assert.ok(Buffer.compare(base, pq.hybridCombine(A32, b2)) !== 0, "تغيير KEM مؤثر");
  });

  test("الترتيب جزء من العقد: تبديل الأسرار = مفتاح مختلف", () => {
    const k1 = pq.hybridCombine(A32, B32);
    const k2 = pq.hybridCombine(B32, A32);
    assert.ok(Buffer.compare(k1, k2) !== 0, "لا قابلية تبديل");
  });

  test("فصل النطاقات: info مختلفة = مفاتيح مستقلة", () => {
    const k1 = pq.hybridCombine(A32, B32, "dm");
    const k2 = pq.hybridCombine(A32, B32, "media");
    assert.ok(Buffer.compare(k1, k2) !== 0);
  });

  test("جلسة هجينة كاملة: المرسل يغلف والمالك يفتح إلى المفتاح نفسه", async () => {
    const kp = pq.mlKemKeypair();
    const ecdh = Buffer.from("ecdh-shared-secret-32-bytes-aaaa", "utf8").subarray(0, 32);
    const { key, ct } = await pq.hybridSession(kp.publicKey, ecdh, "dm");
    const opened = await pq.hybridSessionOpen(kp.privateKey, ct, ecdh, "dm");
    assert.ok(Buffer.compare(key, opened) === 0);
  });
});
