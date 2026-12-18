// ============================================================
// Yijeeb Util-Core — الحزمة النقية الأولى المستخرجة من app/app.js
// (ADR-010 م2: استخراج الحزم النقية أولًا واختبارها معزولة)
//
// عقد الوحدة: دوال بلا DOM وبلا حالة مشتركة — تُشغَّل في المتصفح
// وفي node حرفيًا بنفس الشيفرة (server/tests/util-core.test.js يثبتها).
// jwtMsLeft تمرر التوكن بارامترًا بدل قراءة state العالمية — فتصبح
// قابلة للاختبار المعزول دون أي اعتماد على بيئة العميل.
// الدوال المرتبطة بالـDOM (makeAvatar/mkEl/qrDataUrl) أو بحالة العميل
// (fmtTime/trError) بقيت في app.js — مرشحة لمرحلة م3 لاحقًا.
// النمط: UMD كما في fanout.js — window.YijUtil في المتصفح، module.exports في node.
// ============================================================
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijUtil = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  const AV_COLORS = ["#0D9488", "#0F766E", "#115e59", "#14b8a6", "#0d7490", "#047857", "#0f766e", "#025e56"];

  // YJ-11 (ADR-008): صلاحية توكن الوصول من حقل exp نفسه (فك Payload دون تحقق —
  // الرمز صادر من خادمنا عبر TLS). بالبارامتر لا بالحالة العامة.
  function jwtMsLeft(token) {
    try {
      const parts = String(token || "").split(".");
      if (parts.length !== 3) return 0;
      const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")));
      return payload && payload.exp ? payload.exp * 1000 - Date.now() : 0;
    } catch { return 0; }
  }

  // لون الصورة الرمزية: تجزئة اسم ثابتة النتيجة على لوحة الألوان
  function avColor(name) {
    let h = 0;
    for (const c of name) h = (h * 31 + c.charCodeAt(0)) >>> 0;
    return AV_COLORS[h % AV_COLORS.length];
  }

  function fmtSize(b) {
    if (b < 1024) return b + " B";
    if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KB";
    return (b / 1024 / 1024).toFixed(1) + " MB";
  }

  function fmtDur(s) { return Math.floor(s / 60) + ":" + String(Math.round(s % 60)).padStart(2, "0"); }

  // رقم الأمان: 40 خانة سداسية عشرية في 8 مجموعات من 5 — أو شرطة للقيمة الغائبة
  function formatSafety(hex) {
    const s = String(hex || "");
    return s ? s.slice(0, 40).toUpperCase().match(/.{1,5}/g).join(" ") : "—";
  }

  // فك base64url (مفاتيح push العائلية ترسل بهذه الصيغة) مع تصحيح الحشو
  function urlB64ToUint8Array(b64) {
    const pad = "=".repeat((4 - (b64.length % 4)) % 4);
    const base64 = (b64 + pad).replace(/-/g, "+").replace(/_/g, "/");
    return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
  }

  return { jwtMsLeft, avColor, fmtSize, fmtDur, formatSafety, urlB64ToUint8Array, AV_COLORS };
});
