"use strict";
/* ============================================================
   M4.2 — إثبات مفهوم بوابة دفع سعودية (وهمي آمن) بعنات تكرار (idempotency)
   لا مفاتيح حية ولا شبكة: بوابة محاكاة بحوكمة صارمة —
   - كل طلب دفع يحمل Idempotency-Key: التكرار بنفس المفتاح يعيد النتيجة
     نفسها حرفيًا (لا خصم مزدوج أبدًا)، وبمفتاح مغاير لنفس الطلب = 409.
   - المفاتيح لها مهلة قصيرة وتُنظَّف — لا نمو بلا حدود.
   - المبالغ أعداد صحيحة بالهللات فقط (لا عشريات عائمة في المال).
   - ADR-005 يوثق تقييم mada/Tabby/Tamara والقرار.
   ============================================================ */
const crypto = require("crypto");

const KEY_TTL_MS = 10 * 60 * 1000;   // مهلة عنات التكرار
const KEYS_MAX = 5000;               // سقف الذاكرة
const HALALA_MAX = 5_000_000;        // سقف مبالغ الوهمي (50,000.00 ر.س)

class MockPaymentGateway {
  constructor({ now = () => Date.now(), successRate = 1 } = {}) {
    this.store = new Map(); // key -> { result, orderId, amountHalala, at }
    this.settled = [];      // سجل التسوية الفعلية — لإثبات عدم التكرار
    this._now = now;
    this._successRate = successRate;
  }

  _sweep(now) {
    for (const [k, v] of this.store) if (now - v.at > KEY_TTL_MS) this.store.delete(k);
    while (this.store.size > KEYS_MAX) this.store.delete(this.store.keys().next().value);
  }

  // payload: { orderId, amountHalala } — amountHalala عدد صحيح موجب بالهللات
  charge(idempotencyKey, payload) {
    const now = this._now();
    this._sweep(now);
    if (typeof idempotencyKey !== "string" || idempotencyKey.length < 16 || idempotencyKey.length > 128) {
      return { status: 400, error: "Idempotency-Key مطلوب (16–128 حرفًا)" };
    }
    const { orderId, amountHalala } = payload || {};
    if (typeof orderId !== "string" || !orderId) return { status: 400, error: "orderId مطلوب" };
    if (!Number.isInteger(amountHalala) || amountHalala <= 0 || amountHalala > HALALA_MAX) {
      return { status: 400, error: "المبلغ بالهللات: عدد صحيح موجب ضمن السقف" };
    }
    const hit = this.store.get(idempotencyKey);
    if (hit) {
      if (hit.orderId !== orderId || hit.amountHalala !== amountHalala) {
        // مفتاح واحد معاد استخدامه لطلب مختلف — هجوم تسوية مزدوجة محتمل
        return { status: 409, error: "المفتاح مستخدم لطلب مختلف — لا إعادة استخدام" };
      }
      // إعادة النتيجة نفسها حرفيًا — بلا تسوية جديدة (العنات تعمل)
      // v4-و5: الحالة الأصلية تُعاد حرفيًا (فشل 402 يبقى 402) — كانت الإعادة 200 دائمًا
      return { status: hit.status, settled: hit.result.settled, gatewayRef: hit.result.gatewayRef || null, replayed: true };
    }
    const ok = this._successRate >= 1 || crypto.randomInt(100) < this._successRate * 100;
    const result = ok
      ? { settled: true, gatewayRef: "MOCK-" + crypto.randomBytes(8).toString("hex") }
      : { settled: false };
    this.store.set(idempotencyKey, { result, status: ok ? 200 : 402, orderId, amountHalala, at: now }); // v4-و5: الحالة محفوظة للإعادة
    // القص بعد الإدراج — الحجم لا يتجاوز السقف أبدًا حتى بعد إضافة جديدة
    while (this.store.size > KEYS_MAX) this.store.delete(this.store.keys().next().value);
    if (ok) this.settled.push({ orderId, amountHalala, gatewayRef: result.gatewayRef });
    // حالة HTTP وحقول النتيجة مفصولة — لا نشر يطغى على الحالة
    return { status: ok ? 200 : 402, settled: result.settled, gatewayRef: result.gatewayRef || null, replayed: false };
  }

  settlementsFor(orderId) {
    return this.settled.filter((s) => s.orderId === orderId);
  }
}

module.exports = { MockPaymentGateway, KEY_TTL_MS, HALALA_MAX };
