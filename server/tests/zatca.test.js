"use strict";
/* ============================================================
   M4.1 — فاتورة ZATCA المبسطة: TLV + Base64 — على جهاز التاجر خالصًا
   - البنية: الترتيب المعياري 1..5 بأطوال صحيحة وقيم UTF-8.
   - الحمولة تُفك وتعيد الحقول نفسها (فحص عكسي كما تفعل تطبيقات المسح).
   - الرفض الصارم: حقل ناقص، رقم ضريبي غير رقمي، طابع غير ISO، مبلغ
     عائم/سالب/فوق الحدود، حقل يتجاوز 255 بايت.
   - الضريبة ضمن المبلغ: vat = total − total/(1+rate) — دقة خانتين.
   - صفر وصول للخادم: الوحدة نقية محلية بلا أي شبكة.
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const Z = require("../../app/zatca.js");

const GOOD = {
  sellerName: "مؤسسة تجارية نموذجية",
  vatNumber: "310123456700003",
  timestamp: "2026-12-16T10:00:00Z",
  total: "115.00",
  vat: "15.00",
};

describe("M4.1 — فاتورة ZATCA (TLV/Base64 محلية خالصة)", () => {
  test("البنية: ترتيب الوسوم المعياري وأطوالها وقيم UTF-8 سليمة", () => {
    const u8 = Z.tlvBytes(GOOD);
    assert.equal(u8[0], 1); // وسوم البائع
    let i = 0, order = [];
    while (i < u8.length) { order.push(u8[i]); i += 2 + u8[i + 1]; }
    assert.deepEqual(order, [1, 2, 3, 4, 5], "الوسوم بالترتيب المعياري");
    // اسم البائع UTF-8 قابل للقراءة بالفك
    const p = Z.parse(Buffer.from(u8).toString("base64"));
    assert.equal(p.sellerName, GOOD.sellerName);
    assert.equal(p.vatNumber, GOOD.vatNumber);
    assert.equal(p.timestamp, GOOD.timestamp);
    assert.equal(p.total, GOOD.total);
    assert.equal(p.vat, GOOD.vat);
  });

  test("الحمولة Base64 سليمة وقابلة للفحص العكسي — والبناء حتمي", () => {
    const a = Z.qrPayload(GOOD);
    const b = Z.qrPayload({ ...GOOD });
    assert.equal(a, b, "حتمية: نفس المدخل = نفس الحمولة");
    assert.ok(/^[A-Za-z0-9+/=]+$/.test(a), "Base64 قياسي — جاهز للرمز");
    const back = Z.parse(a);
    assert.deepEqual(back, GOOD);
  });

  test("الضريبة ضمن المبلغ: 115.00 بـ15% → ضريبة 15.00", () => {
    const payload = Z.fromOrder(
      { amount: 115, deliveredAt: 1765872000000 },
      { sellerName: GOOD.sellerName, vatNumber: GOOD.vatNumber, vatRate: 0.15 }
    );
    const p = Z.parse(payload);
    assert.equal(p.total, "115.00");
    assert.equal(p.vat, "15.00");
    // الصفر: total = 100 → vat = 100 − 100/1.15 ≈ 13.04
    const p2 = Z.parse(Z.fromOrder({ amount: 100, deliveredAt: 1765872000000 }, { sellerName: "س", vatNumber: "310123456700003", vatRate: 0.15 }));
    assert.equal(p2.vat, "13.04");
  });

  test("الرفض الصارم: ناقص، رقم ضريبي، طابع، مبلغ، طول — لا فاتورة ناقصة", () => {
    assert.throws(() => Z.tlvBytes({ ...GOOD, sellerName: "" }), /اسم البائع/);
    assert.throws(() => Z.tlvBytes({ ...GOOD, vatNumber: "310ABC" }), /الرقم الضريبي/);
    assert.throws(() => Z.tlvBytes({ ...GOOD, timestamp: "16/12/2026" }), /ISO-8601/);
    assert.throws(() => Z.tlvBytes({ ...GOOD, total: "115.999" }), /الإجمالي/);
    assert.throws(() => Z.tlvBytes({ ...GOOD, vat: "-15" }), /الضريبة/);
    assert.throws(() => Z.tlvBytes({ ...GOOD, sellerName: "س".repeat(300) }), /اسم البائع/, "أولًا سقف الأحرف");
    assert.throws(() => Z.tlvBytes({ ...GOOD, sellerName: "س".repeat(150) }), /255/, "150 حرفًا عربيًا = 300 بايت — سقف TLV");
    assert.throws(() => Z.tlvBytes({ ...GOOD, total: undefined }), /الإجمالي/);
  });

  test("فك حمولة تالفة → رفض صريح", () => {
    const good = Z.qrPayload(GOOD);
    const bytes = Buffer.from(good, "base64");
    bytes[1] = 200; // طول كاذب يتجاوز الحمولة
    assert.throws(() => Z.parse(Buffer.from(bytes).toString("base64")), /TLV تالف/);
  });
});

  test("درس المراجعة 2026-12-17: TLV بلا بايت طول (مبتور عند الوسم الأخير) يُرفض — كان يُحلل كقيمة فارغة", () => {
    assert.throws(() => Z.parse(Buffer.from([5]).toString("base64")), /TLV تالف/); // وسم بلا طول
    assert.throws(() => Z.parse(Buffer.from([1, 3, 0x41, 0x42]).toString("base64")), /TLV تالف/); // قيمة أقصر من الطول
  });
