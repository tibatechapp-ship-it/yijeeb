// ============================================================
// Yijeeb AI-Assist — مساعد عربي متدرج يحترم E2EE وموافقة المستخدم — W4-م5
// المستوى 0 (افتراضي): ردود سريعة وقواعد محلية — 0 MB فوق assistant.js،
// يعمل على كل هاتف فورًا وبلا أي إرسال لأي طرف.
// المستوى 1 (اختياري): نقطة Ollama ذاتية الاستضافة يحددها المستخدم —
// بموافقة صريحة لكل طلب؛ لا قراءة صامتة للمحادثات إطلاقًا. تقييد
// العنوان: https أو http على localhost/شبكة محلية حصرًا.
// المستوى 2: فحص قدرة الجهاز (WebGPU) — بلا تحميل أي ملف نموذج هنا.
// ملاحظة ADR-013: CSP connect-src الصارم قد يمنع المستوى 1 في الويب —
// تفعيله قرار مشغل موثق في trust.html لا سلوك صامت.
// تصدير مزدوج: window.YijAiAssist في المتصفح، module.exports في Node.
// ============================================================
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijAiAssist = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  "use strict";

  // ردود المستوى 0 — قوالب جاهزة لسياقات التجارة اليومية بالعربية
  const QUICK_REPLIES = Object.create(null);
  Object.assign(QUICK_REPLIES, {
    order_ask: [
      "طلبك الآن قيد التجهيز وسيصلك تحديث الحالة مباشرة.",
      "أبشر، خرج الطلب للمندوب وتقدر تتابع الخطوات من بطاقة الطلب.",
      "نعتذر عن التأخير — عطني رقم الطلب وأشيك لك فوراً.",
    ],
    greeting: [
      "يا هلا ومسهلا، أبشر كيف أخدمك؟",
      "حياك الله، تفضل بطلبك.",
    ],
    price_ask: [
      "السعر شامل الضريبة والتفاصيل موجودة في بطاقة العرض.",
      "الكمية متوفرة حالياً، تحب أعتمد لك الطلب؟",
    ],
    thanks: [
      "العفو، نسعد بخدمتك دائماً.",
      "شرفنا تعاملك معنا، في أمان الله.",
    ],
  });

  function classifyArabicIntent(text) {
    if (typeof text !== "string") return "greeting";
    const t = text.trim();
    if (!t) return "greeting";
    if (/(وين|تأخر|تأخير|وصل|الطلب|مندوب)/.test(t)) return "order_ask";
    if (/(بكم|السعر|سعر|خصم|عرض|توصيل)/.test(t)) return "price_ask";
    if (/(شكر|يعطيك|مشكور|لاهنت|تسلم)/.test(t)) return "thanks";
    return "greeting";
  }

  // المستوى 0: اقتراحات فورية على الجهاز — بلا شبكة وبلا نماذج
  function suggestLocalReplies(incomingText) {
    const intent = classifyArabicIntent(incomingText);
    return {
      tier: 0,
      intent,
      suggestions: (QUICK_REPLIES[intent] || QUICK_REPLIES.greeting).slice(),
    };
  }

  // تقييد عنوان خادم ذاتي: https أيًّا كان، أو http على localhost/شبكة محلية
  function validateSelfHostedEndpoint(rawUrl) {
    if (typeof rawUrl !== "string") return null;
    let u;
    try { u = new URL(rawUrl.trim()); } catch { return null; }
    const host = u.hostname.toLowerCase();
    const isLocal =
      host === "localhost" ||
      host === "::1" ||
      host === "[::1]" ||
      host === "127.0.0.1" ||
      /^192\.168\.\d{1,3}\.\d{1,3}$/.test(host) ||
      /^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host) ||
      /^172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}$/.test(host);

    if (u.protocol === "https:") return u.origin + u.pathname.replace(/\/$/, "");
    if (u.protocol === "http:" && isLocal) return u.origin + u.pathname.replace(/\/$/, "");
    return null;
  }

  // المستوى 1: استدعاء Ollama الذاتي — userConsent === true إلزامي قبل أي قراءة
  async function draftWithSelfHostedOllama(opts) {
    if (!opts || typeof opts !== "object" || opts.userConsent !== true) {
      return { ok: false, error: "يتطلب موافقة صريحة من المستخدم قبل قراءة الرسالة" };
    }
    const base = validateSelfHostedEndpoint(opts.endpoint);
    if (!base) {
      return { ok: false, error: "عنوان الخادم الذاتي غير صالح (استخدم https أو شبكة محلية)" };
    }
    const text = typeof opts.text === "string" ? opts.text.trim().slice(0, 1200) : "";
    const model = typeof opts.model === "string" && /^[a-zA-Z0-9._:-]{1,64}$/.test(opts.model)
      ? opts.model
      : "qwen2.5:3b";
    if (!text) return { ok: false, error: "النص فارغ" };

    const mode = opts.mode === "summarize"
      ? "لخّص الرسالة التالية في سطرين بالعربية"
      : "اقترح رداً عربياً مهذباً ومختصراً";
    const ctrl = typeof AbortController === "function" ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), 12000) : null;

    try {
      const res = await fetch(base + "/api/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model,
          prompt: mode + ":\n" + text,
          stream: false,
        }),
        signal: ctrl ? ctrl.signal : undefined,
      });
      if (!res.ok) return { ok: false, error: "HTTP " + res.status };
      const data = await res.json();
      const out = data && typeof data.response === "string" ? data.response.trim() : "";
      return out ? { ok: true, tier: 1, text: out } : { ok: false, error: "استجابة فارغة" };
    } catch {
      return { ok: false, error: "تعذر الوصول إلى الخادم الذاتي" };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  // المستوى 2: فحص قدرة الجهاز دون تحميل أي ملف — قرار المستخدم لاحقًا
  function detectOnDeviceCapability() {
    const hasWebGpu = typeof navigator !== "undefined" && !!navigator.gpu;
    const memGb = typeof navigator !== "undefined" && typeof navigator.deviceMemory === "number"
      ? navigator.deviceMemory
      : 0;
    return {
      tier0Ready: true,
      tier2Recommended: hasWebGpu && memGb >= 6,
      hasWebGpu,
      deviceMemoryGb: memGb,
    };
  }

  return {
    classifyArabicIntent,
    suggestLocalReplies,
    validateSelfHostedEndpoint,
    draftWithSelfHostedOllama,
    detectOnDeviceCapability,
  };
});
