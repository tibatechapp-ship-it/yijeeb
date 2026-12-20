"use strict";
/* ============================================================
   اختبارات F4 — مجموعة Zero Metadata:
   ت1 إبهام التاريخ (obfuscateTs) — توزيع منتظم ونطاق وعدم تسريب الزمن الحقيقي
   ت3 الحشو بفئات (padToBucket) — دلو/فك/عشوائية/تجاوز/دورة تشفير كاملة
   ت7 الحشو متعدد المستويات — دلو حسب النوع + انعدام الارتباط بالحجم الخام
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const C = require("../../app/crypto.js");

const DAY = 86400000;
const NOW = 1700000000000;

describe("F4-ت1: إبهام التاريخ", () => {
  test("الطابع المضبب يبقى داخل ±5 أيام من الزمن الحقيقي", () => {
    for (let i = 0; i < 500; i++) {
      const ob = C.obfuscateTs(NOW);
      assert.ok(Number.isInteger(ob), "عدد صحيح");
      const diff = Math.abs(ob - NOW);
      assert.ok(diff <= 5 * DAY, "diff=" + diff);
    }
  });

  test("التوزيع منتظم على القيم الـ11 بلا انحياز (كل إزاحة تظهر)", () => {
    // عقد إحصائي (TEST-002): الحد 6σ المشتق من تباين ذات الحدث للعينة، لا حد نسبة صارم.
    // درس CI (run 50670605032): حد ±10% = 4.7σ عند N=22000 يعلو مرة كل ~30 ألف تشغيل —
    // فشل مرّة بإزاحة 3: 2214 (5.02σ) بينما نجح التشغيل الموازي ومحليًا على نفس الالتزام.
    // عينة ×10 (220k) تثبت انحيازًا بنيويًا صفرًا (أقصى انحراف 1.4σ) ⇒ الفشل ذيل إحصائي لا عيب.
    // القدرة على الصيد محفوظة: دلو غائب (2000σ=47) أو نصف الوزن (~47σ) أو انحراف ≥13% يُفشل حتمًا.
    const counts = new Array(11).fill(0);
    const N = 22000;
    for (let i = 0; i < N; i++) {
      const offset = Math.round((C.obfuscateTs(NOW) - NOW) / DAY) + 5;
      counts[offset]++;
    }
    const expected = N / 11;
    const sigma = Math.sqrt(N * (1 / 11) * (10 / 11));
    const tol = 6 * sigma; // ≈256 عند N=22000 — احتمال تجاوز أي دلو < 2e-7 لكل تشغيل
    for (let k = 0; k < 11; k++) {
      assert.ok(Math.abs(counts[k] - expected) < tol,
        `إزاحة ${k - 5}: ${counts[k]} مقابل المتوقع ${Math.round(expected)} (±${Math.round(tol)})`);
    }
    assert.equal(counts.reduce((a, b) => a + b, 0), N, "مجموع الدلاء = N بلا إزاحة ضائعة");
  });

  test("الزمن الحقيقي لا يظهر في أي حقل — الإزاحة لا تكون صفرًا حتميًا", () => {
    // على 200 رسالة لا يجوز أن تتطابق كل الطوابع المضببة مع الحقيقي (احتمال ذلك ≈ 0)
    let exact = 0;
    for (let i = 0; i < 200; i++) if (C.obfuscateTs(NOW) === NOW) exact++;
    assert.ok(exact < 60, "exact=" + exact + " — توزيع غير منتظم");
  });

  test("isPlausibleTs: داخل ±6 أيام مقبول، خارجها رفض، والقيم الشاذة رفض", () => {
    assert.equal(C.isPlausibleTs(NOW + 5 * DAY, NOW), true);
    assert.equal(C.isPlausibleTs(NOW - 5 * DAY, NOW), true);
    assert.equal(C.isPlausibleTs(NOW, NOW), true);
    assert.equal(C.isPlausibleTs(NOW + 7 * DAY, NOW), false);
    assert.equal(C.isPlausibleTs(NOW - 30 * DAY, NOW), false);
    assert.equal(C.isPlausibleTs("abc", NOW), false);
    assert.equal(C.isPlausibleTs(-5, NOW), false);
    assert.equal(C.isPlausibleTs(1.5, NOW), false);
    assert.equal(C.isPlausibleTs(NOW, NaN), false);
  });

  test("الفرز لا يتأثر: معرفات متزايدة تحفظ الترتيب حتى لو مضببت الأزواج", () => {
    const msgs = [1, 2, 3, 4, 5].map((id) => ({ id, time: C.obfuscateTs(NOW + id) }));
    const byId = [...msgs].sort((a, b) => a.id - b.id).map((m) => m.id);
    assert.deepEqual(byId, [1, 2, 3, 4, 5]);
  });
});

describe("F4-ت3: الحشو بفئات", () => {
  test("دورة حشو/فك كاملة: الحمولة الأصلية تُستعاد حرفيًا", () => {
    const payload = "نص معتم للاختبار داخل حاوية الحشو";
    const { container } = C.padToBucket(payload);
    assert.equal(C.unpadFromBucket(container), payload);
  });

  test("كل حمولة أصغر من 512 بايت تُحشى إلى الدلو 512 بالضبط", () => {
    for (const len of [1, 10, 200, 499, 511]) {
      const { container, bucket, realLen } = C.padToBucket("A".repeat(len));
      assert.equal(bucket, 512, "len=" + len);
      assert.equal(realLen, len);
      const o = JSON.parse(container);
      assert.equal(o.v, 3);
      assert.equal(o.c.length, 512);
      assert.equal(o.n, len);
    }
  });

  test("حمولة عربية تهبط في الدلو الصحيح بالمحاسبة البايتية — لا تسريب للطول الفعلي", () => {
    const { container, bucket } = C.padToBucket(JSON.stringify({ k: "text", x: "م".repeat(90) }));
    assert.equal(bucket, 512);
    const o = JSON.parse(container);
    assert.ok(o.c.length > o.n, "الحشو أطول من المحتوى الحقيقي");
    assert.ok(C.unpadFromBucket(container).startsWith("{\"k\":\"text\""));
  });

  test("أحجام متوسطة تهبط على دلوها الصحيح (1K/4K/16K) — محاسبة بايتات صارمة", () => {
    assert.equal(C.padToBucket("A".repeat(511)).bucket, 512);
    assert.equal(C.padToBucket("A".repeat(512)).bucket, 1024); // > الدلو حصراً
    assert.equal(C.padToBucket("A".repeat(1024)).bucket, 4096);
    assert.equal(C.padToBucket("A".repeat(1025)).bucket, 4096);
    assert.equal(C.padToBucket("A".repeat(4096)).bucket, 16384);
    assert.equal(C.padToBucket("A".repeat(4097)).bucket, 16384);
    assert.equal(C.padToBucket("A".repeat(16384)).bucket, 0); // فوق الأكبر: بلا حشو
  });

  test("فوق أكبر دلو: بلا حشو والفك يعيد الأصل (توافق المرفقات الكبيرة)", () => {
    const big = "A".repeat(20000);
    const { container, bucket } = C.padToBucket(big);
    assert.equal(bucket, 0);
    const o = JSON.parse(container);
    assert.equal(o.c, big);
    assert.equal(C.unpadFromBucket(container), big);
  });

  test("الحشو عشوائي: حاويتان لنفس الحمولة تختلفان في الحشو", () => {
    const a = JSON.parse(C.padToBucket("A".repeat(10)).container).c;
    const b = JSON.parse(C.padToBucket("A".repeat(10)).container).c;
    assert.equal(a.length, b.length);
    assert.notEqual(a, b, "الحشو يجب أن يختلف بين الرسائل");
  });

  test("فك حاوية تالفة/مزوّرة يفشل صراحةً", () => {
    assert.throws(() => C.unpadFromBucket("{\"v\":4,\"n\":5,\"c\":\"AAAA\"}"));
    assert.throws(() => C.unpadFromBucket("{\"v\":3,\"n\":99,\"c\":\"AA\"}")); // n أكبر من c
    assert.throws(() => C.unpadFromBucket("{\"v\":3,\"n\":-1,\"c\":\"AA\"}"));
    assert.throws(() => C.unpadFromBucket("ليست حاوية"));
  });

  test("isPaddedContainer يميّز الحاويات عن النصوص المعتمة القديمة", () => {
    const { container } = C.padToBucket("A".repeat(10));
    assert.equal(C.isPaddedContainer(container), true);
    assert.equal(C.isPaddedContainer("QUJDREVG"), false); // نص معتم قديم (base64)
    assert.equal(C.isPaddedContainer("{}"), false);
    assert.equal(C.isPaddedContainer("{\"v\":3,\"c\":\"AA\"}"), false); // بلا n
    assert.equal(C.isPaddedContainer("x"), false);
  });
});

describe("F4-ت7: الحشو متعدد المستويات", () => {
  test("دلو النص القصير = 512 بغض النظر عن طوله الخام الصغير", () => {
    for (const len of [3, 50, 120]) {
      const r = C.padToBucket("B".repeat(len), C.PADDING_BUCKETS, 0);
      assert.equal(r.bucket, 512);
    }
  });

  test("دلو الوسائط = 16K حتى لو كانت الحمولة صغيرة (قطع ارتباط النوع بالحجم)", () => {
    const r = C.padToBucket("C".repeat(10), C.PADDING_BUCKETS, 3);
    assert.equal(r.bucket, 16384);
    assert.equal(JSON.parse(r.container).c.length, 16384);
  });

  test("دلو مطلوب أصغر من الحمولة الحقيقية يرقى إلى أول دلو يفي — لا خسارة أبدًا", () => {
    const r = C.padToBucket("D".repeat(5000), C.PADDING_BUCKETS, 0); // طلب 512 لحمولة 5000 بايت
    assert.equal(r.bucket, 16384);
    assert.equal(C.unpadFromBucket(r.container), "D".repeat(5000));
  });

  test("حمولة كبيرة فوق 16K مع دلو وسائط: بلا حشو ولا خسارة", () => {
    const r = C.padToBucket("E".repeat(17000), C.PADDING_BUCKETS, 3);
    assert.equal(r.bucket, 0);
    assert.equal(C.unpadFromBucket(r.container), "E".repeat(17000));
  });

  test("فهرس دلو خارج النطاق يُقيَّد بأمان", () => {
    assert.equal(C.padToBucket("A", C.PADDING_BUCKETS, -5).bucket, 512);
    assert.equal(C.padToBucket("A", C.PADDING_BUCKETS, 99).bucket, 16384);
  });

  test("دورة تشفير كاملة: حشو ← تشفير ← فك ← قصّ — النص الأصلي سليم", async () => {
    const key = await C.generateGroupKey();
    const env = { k: "text", x: "رسالة عربية للتحقق من الحشو والتشفير معًا" };
    const padded = C.padToBucket(JSON.stringify(env), C.PADDING_BUCKETS, 0);
    const { ciphertext, iv } = await C.encrypt(key, padded.container);
    const opened = await C.decrypt(key, ciphertext, iv);
    assert.equal(JSON.parse(C.unpadFromBucket(opened)).x, env.x);
  });
});
