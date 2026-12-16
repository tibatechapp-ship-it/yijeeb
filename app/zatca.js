// ============================================================
// Yijeeb M4.1 — فاتورة ZATCA المبسطة داخل الحاوية المشفرة
// رمز QR للفاتورة الضريبية المبسطة (المرحلة الأولى من مواصفة ZATCA):
// TLV بخمسة حقول إلزامية ثم Base64 — يولَّد على جهاز التاجر محليًا خالصًا،
// صفر وصول للخادم (الفاتورة بيانات التاجر لا تُرسل قط).
// الترميز: Tag(1B) | Length(1B) | Value(UTF-8) — بالترتيب المعياري:
//   1 اسم البائع · 2 الرقم الضريبي · 3 الطابع الزمني (ISO-8601)
//   4 إجمالي الفاتورة بالضريبة · 5 إجمالي ضريبة القيمة المضافة
// المرجع: موقع ZATCA الرسمي — مواصفة رمز QR للفاتورة المبسطة (Phase 1)
// يعمل في المتصفح (window.YijZatca) وفي Node (module.exports) للاختبارات.
// ============================================================
const YijZatca = (() => {
  const enc = new TextEncoder();
  const TAGS = { SELLER: 1, VAT_NUMBER: 2, TIMESTAMP: 3, TOTAL: 4, VAT: 5 };
  const DECIMAL_RE = /^\d{1,13}(\.\d{1,2})?$/;
  const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/;

  // مبلغ عشري سليم: حتى 13 خانة صحيحة + حتى خانتين عشريتين — بلا أسس/فواصل غريبة
  function validAmount(s) {
    return typeof s === "string" && DECIMAL_RE.test(s) && Number(s) >= 0;
  }

  // TLV كامل: يرفض أي حقل ناقص أو شكله غير سليم — لا فاتورة ناقصة تُولَّد
  function tlvBytes({ sellerName, vatNumber, timestamp, total, vat }) {
    if (typeof sellerName !== "string" || !sellerName.trim() || sellerName.length > 200) {
      throw new Error("اسم البائع مطلوب (≤200 حرفًا)");
    }
    if (typeof vatNumber !== "string" || !/^\d{10,15}$/.test(vatNumber)) {
      throw new Error("الرقم الضريبي: 10–15 رقمًا");
    }
    if (typeof timestamp !== "string" || !ISO_RE.test(timestamp)) {
      throw new Error("الطابع الزمني بصيغة ISO-8601");
    }
    if (!validAmount(total)) throw new Error("الإجمالي: عدد عشري حتى خانتين");
    if (!validAmount(vat)) throw new Error("إجمالي الضريبة: عدد عشري حتى خانتين");
    const fields = [
      [TAGS.SELLER, sellerName],
      [TAGS.VAT_NUMBER, vatNumber],
      [TAGS.TIMESTAMP, timestamp],
      [TAGS.TOTAL, total],
      [TAGS.VAT, vat],
    ];
    const out = [];
    for (const [tag, value] of fields) {
      const bytes = enc.encode(String(value));
      if (bytes.length > 255) throw new Error("طول حقل يتجاوز 255 بايت");
      out.push(tag, bytes.length, ...bytes);
    }
    return new Uint8Array(out);
  }

  function b64(u8) {
    let s = "";
    for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
    return (typeof btoa === "function" ? btoa(s) : Buffer.from(u8).toString("base64"));
  }

  // الحمولة النهائية للرمز — Base64(TLV) كما تتوقع تطبيقات الفحص
  function qrPayload(invoice) {
    return b64(tlvBytes(invoice));
  }

  // فك للتحقق/العرض — يقرأ TLV ويعيد الحقول (أداة الفحص تعكس العملية)
  function parse(payloadB64) {
    const u8 = (typeof atob === "function"
      ? Uint8Array.from(atob(payloadB64), (c) => c.charCodeAt(0))
      : new Uint8Array(Buffer.from(payloadB64, "base64")));
    const dec = new TextDecoder();
    const fields = {};
    let i = 0;
    while (i < u8.length) {
      // بايت الطول مفقود في نهاية الحمولة = TLV مبتور — لا يُقرأ كقيمة فارغة صامتة
      if (i + 1 >= u8.length) throw new Error("TLV تالف");
      const tag = u8[i];
      const len = u8[i + 1];
      if (i + 2 + len > u8.length) throw new Error("TLV تالف");
      fields[tag] = dec.decode(u8.subarray(i + 2, i + 2 + len));
      i += 2 + len;
    }
    return { sellerName: fields[1], vatNumber: fields[2], timestamp: fields[3], total: fields[4], vat: fields[5] };
  }

  // من حدث طلب مسلَّم في السجل المحلي للتجار — الاسم/الرقم من إعدادات التاجر المحلية
  function fromOrder(order, merchant) {
    if (!order || !merchant) return null;
    const total = Number(order.amount ?? order.total);
    const vatRate = Number(merchant.vatRate ?? 0.15);
    if (!Number.isFinite(total) || total < 0 || !Number.isFinite(vatRate) || vatRate < 0) return null;
    // الضريبة ضمن المبلغ: total = net + vat → vat = total − total/(1+rate)
    const vatIncluded = Math.round((total - total / (1 + vatRate)) * 100) / 100;
    return qrPayload({
      sellerName: String(merchant.sellerName || merchant.name || ""),
      vatNumber: String(merchant.vatNumber || ""),
      timestamp: new Date(order.deliveredAt || order.at || Date.now()).toISOString().replace(/\.\d{3}Z$/, "Z"),
      total: total.toFixed(2),
      vat: vatIncluded.toFixed(2),
    });
  }

  return { TAGS, tlvBytes, qrPayload, parse, fromOrder, validAmount };
})();

if (typeof window !== "undefined") window.YijZatca = YijZatca;
if (typeof module !== "undefined" && module.exports) module.exports = YijZatca;
