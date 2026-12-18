"use strict";
/* ============================================================
   M4.2 — إثبات مفهوم بوابة الدفع الوهمية: عنات التكرار (idempotency)
   - التكرار بنفس المفتاح = النتيجة نفسها حرفيًا وبلا تسوية ثانية.
   - المفتاح نفسه لطلب مختلف = 409 (لا تسوية مزدوجة).
   - المبالغ هللات صحيحة حصرًا — عشريات/سالب/فوق السقف = 400.
   - المفاتيح تُنظَّف بالمهلة والسقف — لا نمو بلا حدود.
   - مفتاح قصير/غائب = 400 قبل أي منطق.
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const { MockPaymentGateway, KEY_TTL_MS } = require("../payments-poc");

describe("M4.2 — بوابة الدفع الوهمية بعنات التكرار", () => {
  const K = "idem-key-0123456789abcdef";
  const ORDER = { orderId: "ord-1", amountHalala: 11500 };

  test("تسوية واحدة: التكرار بنفس المفتاح يعيد المرجع نفسه بلا تسوية ثانية", () => {
    const gw = new MockPaymentGateway();
    const r1 = gw.charge(K, ORDER);
    assert.equal(r1.status, 200);
    assert.equal(r1.replayed, false);
    const r2 = gw.charge(K, ORDER);
    assert.equal(r2.status, 200);
    assert.equal(r2.replayed, true, "إعادة نتيجة لا تنفيذًا جديدًا");
    assert.equal(r2.gatewayRef, r1.gatewayRef);
    assert.equal(gw.settlementsFor("ord-1").length, 1, "تسوية واحدة فقط رغم التكرار");
  });

  test("نفس المفتاح لطلب مختلف = 409 — لا تسوية مزدوجة أبدًا", () => {
    const gw = new MockPaymentGateway();
    gw.charge(K, ORDER);
    const r = gw.charge(K, { orderId: "ord-2", amountHalala: 11500 });
    assert.equal(r.status, 409);
    assert.equal(gw.settlementsFor("ord-2").length, 0);
    const r2 = gw.charge(K, { orderId: "ord-1", amountHalala: 20000 });
    assert.equal(r2.status, 409, "المبلغ كذلك جزء من هوية الطلب");
  });

  test("التحقق المالي: هللات صحيحة حصرًا — ومفتاح سليم قبل أي منطق", () => {
    const gw = new MockPaymentGateway();
    assert.equal(gw.charge(K, { orderId: "o", amountHalala: 11.5 }).status, 400, "عشري مرفوض");
    assert.equal(gw.charge(K, { orderId: "o", amountHalala: -5 }).status, 400);
    assert.equal(gw.charge(K, { orderId: "o", amountHalala: 5_000_001 }).status, 400, "فوق السقف");
    assert.equal(gw.charge("قصير", ORDER).status, 400, "مفتاح قصير");
    assert.equal(gw.charge(undefined, ORDER).status, 400, "بلا مفتاح");
    assert.equal(gw.charge(K, { orderId: "", amountHalala: 100 }).status, 400, "بلا طلب");
    assert.equal(gw.settled.length, 0, "لا شيء سُوّي من المدخلات الفاشلة");
  });

  test("المهلة والسقف: مفتاح منتهي يُنسى — والسجل لا ينمو بلا حدود", () => {
    let now = 1_000_000;
    const gw = new MockPaymentGateway({ now: () => now });
    gw.charge(K, ORDER);
    now += KEY_TTL_MS + 1;
    const r = gw.charge(K, ORDER);
    assert.equal(r.replayed, false, "المفتاح انتهى — تسوية جديدة بمفتاح نظيف");
    assert.equal(gw.settlementsFor("ord-1").length, 2, "بعد انتهاء المهلة تسمح البيئة بعملية جديدة (سلوك البوابات الفعلي)");
    // السقف: أكثر من KEYS_MAX → الأقدم يُطرد
    const gw2 = new MockPaymentGateway({ now: () => now });
    for (let i = 0; i < 5100; i++) {
      gw2.charge("idem-key-" + i.toString(16).padStart(16, "0"), { orderId: "o" + i, amountHalala: 100 });
    }
    assert.ok(gw2.store.size <= 5000, "السجل مقيد بالسقف");
  });

  // مراجعة 2026-12 (v4-و5): الحالة الأصلية جزء من «النتيجة نفسها حرفيًا» —
  // كانت إعادة الفاشل تعيد 200 دائمًا فتُفقد تسوية حالة الفشل
  test("إعادة دفعة فاشلة تعيد 402 الأصلي لا 200", () => {
    const gw = new MockPaymentGateway({ successRate: 0 });
    const kf = "fail-key-0123456789abcdef";
    const r1 = gw.charge(kf, ORDER);
    assert.equal(r1.status, 402);
    assert.equal(r1.settled, false);
    const r2 = gw.charge(kf, ORDER);
    assert.equal(r2.status, 402, "الحالة الأصلية تُعاد حرفيًا");
    assert.equal(r2.replayed, true);
    assert.equal(r2.settled, false);
  });
});
