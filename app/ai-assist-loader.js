// ============================================================
// Yijeeb AI-Assist Loader — تحميل كسول حقيقي لوحدة المساعد المحلي
// W6-05 (مراجعة 2026-12-21): W5-03 أوقف التحميل المبكر لai-assist.js
// (صفر بايت إقلاعيًا) لكن لم يربط تحميلًا كسولًا — الوحدة بقيت غير
// مستدعاة إطلاقًا (صفر مرجع في assistant.js). هذا المحمّل يجلبها عند
// أول فتح للوحة المساعد فقط:
// - وعد واحد لكل دورة حياة الصفحة (لا تكرار وسوم script للمسار نفسه)
// - إعادة تهيئة عند الفشل — فشل شبكة مؤقت لا يقتل المحاولة للأبد
// - resolve فوري إن كانت الوحدة موجودة أصلًا أو بعد onload
// - لا بايت مساعد يُجلب قبل فعل المستخدم (فتح اللوحة)
// النمط: UMD — window.YijAiAssistLoader في المتصفح، module.exports في
// Node (اختبارات سلوكية حقيقية بعقد DOM محقون في
// tests/w5-1-launch-polish.test.js).
// ============================================================
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijAiAssistLoader = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  "use strict";

  const SCRIPT_SRC = "/ai-assist.js";

  /**
   * يبني محمّلًا بDOM محقون — قابل للاختبار السلوكي بلا متصفح.
   * @param {object} deps { doc, win, globalName, src }
   */
  function createAiAssistLoader({ doc, win, globalName = "YijAiAssist", src = SCRIPT_SRC }) {
    let pending = null;

    function ensure() {
      const existing = win[globalName];
      if (existing) return Promise.resolve(existing);
      if (pending) return pending;
      pending = new Promise((resolve, reject) => {
        const s = doc.createElement("script");
        s.src = src;
        s.async = true;
        s.onload = () => {
          const loaded = win[globalName];
          if (loaded) { resolve(loaded); return; }
          pending = null; // الوسم حمل لكن الوحدة غائبة — اسمح بمحاولة لاحقة
          reject(new Error("ai-assist: الوحدة غير موجودة بعد التحميل — " + src));
        };
        s.onerror = () => {
          pending = null; // فشل جلب (أوفلاين) — المحاولة القادمة تبدأ من جديد
          reject(new Error("ai-assist: فشل جلب " + src + " — حاول لاحقًا"));
        };
        (doc.head || doc.documentElement).appendChild(s);
      });
      return pending;
    }

    function _resetForTests() { pending = null; }

    return { ensure, _resetForTests, SCRIPT_SRC: src };
  }

  const browserReady = typeof document !== "undefined" && typeof window !== "undefined";
  const defaultLoader = browserReady
    ? createAiAssistLoader({ doc: document, win: window })
    : null;

  return {
    createAiAssistLoader,
    ensure: defaultLoader ? defaultLoader.ensure : null,
    _resetForTests: defaultLoader ? defaultLoader._resetForTests : null,
  };
});
