// ============================================================
// Yijeeb F5-ت9-ب — تغليف مفتاح الرسالة لكل جهاز (fan-out per-device)
//
// الفكرة (من وثيقة التصاميم): رسالة DM تُشفَّر مرة واحدة بمفتاح رتشة،
// ويُغلَّف مفتاح الرسالة (mk) لكل جهاز مستهدف بجلسة ECDH مستقلة
// (مفتاح جهاز المرسل × مفتاح جهاز المستقبل المسجل). كل جهاز يفك
// تغليفته الخاصة بلا مساس بسلاسل الرتشة — فتعمل الأجهزة المتعددة
// للمستقبل والصدى عبر أجهزة المرسل كاملة.
//
// نافذة التوافق: الحاوية الخارجية تبقى {v:2,w} القابلة للقراءة من أي
// عميل قائم، ويُضاف حقل اختياري d:[{did,wk,iv,spk}] يتجاهله العميل
// القديم كليًا (يفك بالمسار القديم). العميل الجديد يجرب d أولًا
// ويسقط للمسار القديم عند غيابها/فشلها. بعد انتهاء النافذة (عميل
// مستقبلي) فقط ينتقل رقم الحاوية إلى v:3 ويُحذف الاعتماد على السلسلة.
//
// YJ4-008 (مراجعة KWAEN-4): التصحيح الصادق — الحاوية الخارجية b64(JSON) مقروءة
// للخادم: يرى v، وترويسات الرتشة/التأسيس داخل w (incl. rh)، وحقل d كاملًا أي عدد
// الأجهزة المستهدفة ومعرّفاتها. المعتم حصريًا هو محتوى الرسالة داخل w. هذا حدّ
// معلن في صفحة الثقة؛ إخفاؤه تقييديًا يتطلب طبقة غلاف خارجية مشفرة (مؤجل موثق).
// ============================================================
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijFanout = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  const FANOUT_VERSION = 1; // إصدار صيغة d — يتقدم مع أي تغيير مستقبلي
  const MAX_DEVICE_ENTRIES = 12; // سقف التغليفات لكل رسالة — يحمي حجم الحاوية

  function validEntry(e) {
    if (!(e && typeof e === "object"
      && typeof e.did === "string" && e.did.length >= 8 && e.did.length <= 64
      && typeof e.wk === "string" && e.wk.length > 16 && e.wk.length <= 600
      && typeof e.iv === "string" && e.iv.length >= 12 && e.iv.length <= 100
      && typeof e.spk === "string" && e.spk.length >= 80 && e.spk.length <= 400)) return false;
    // M3.3: تغليفة هجينة اختيارية (dpqw1) — حقول kc/f صارمة عند الوجود، والغائبان
    // = تغليفة كلاسيكية تتجاهلها الأجهزة الجديدة بسقوطها للمسار القديم (نافذة التوافق)
    if (e.f != null) {
      if (e.f !== "dpqw1") return false;
      if (typeof e.kc !== "string" || e.kc.length < 100 || e.kc.length > 2000) return false;
    }
    return true;
  }

  // يبني عنصر تغليفة من ناتج YijCrypto.wrapForDevice للمستهدف
  function buildEntry(targetDevice, wrapped) {
    if (!targetDevice || !wrapped || !targetDevice.id) return null;
    const e = { did: targetDevice.id, wk: wrapped.wrapped_key, iv: wrapped.iv, spk: wrapped.sender_public_key };
    if (wrapped.f === "dpqw1" && wrapped.kc) { e.f = wrapped.f; e.kc = wrapped.kc; } // M3.3: الهجينة تمر كما هي
    return validEntry(e) ? e : null;
  }

  // يلحق التغليفات بحاوية الرتشة {v:2,w} — بلا عناصر صالحة يعيد الحاوية كما هي
  // (ثبات العقد: الحاوية الناتجة تظل v:2 وw.rh موجودة — شرط المسار القديم عند العميل)
  function attach(container, entries) {
    if (!container || container.v !== 2 || !container.w || !Array.isArray(entries)) return container;
    const list = [];
    for (const e of entries) {
      if (validEntry(e)) list.push(e);
      if (list.length >= MAX_DEVICE_ENTRIES) break;
    }
    if (!list.length) return container;
    return { v: 2, w: Object.assign({}, container.w, { dv: FANOUT_VERSION }), d: list };
  }

  // يبحث عن تغليفة جهاز معين — يعيد null إن لم توجد أو كان الشكل تالفًا
  function findEntry(container, deviceId) {
    if (!container || !Array.isArray(container.d) || typeof deviceId !== "string") return null;
    const hit = container.d.find((e) => e && e.did === deviceId);
    return validEntry(hit) ? hit : null;
  }

  return { FANOUT_VERSION, MAX_DEVICE_ENTRIES, validEntry, buildEntry, attach, findEntry };
});
