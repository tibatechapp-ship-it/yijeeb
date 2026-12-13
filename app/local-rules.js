// Yijeeb F4 — القواعد المحلية: التمييز/التجاهل (ت6) + الرد التلقائي (ت26)
// كل شيء محلي خالص: لا يعبر أي حقل منها إلى الخادم حفاظًا على الميتاداتا.
// مصادر الأنماط: DankChat (Mentions/Highlights/Ignores) وWatomatic (الرد الآلي).
// تصدير مزدوج: window في المتصفح، module.exports في Node (للاختبارات).
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijLocalRules = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  // تحليل نص القواعد (أسطر أو فواصل) إلى كلمات مفتاحية نظيفة وفريدة
  function parseKeywords(text) {
    if (typeof text !== "string") return [];
    const out = [];
    const seen = new Set();
    for (const raw of text.split(/[\n,،]+/)) {  // \n + الفاصلة اللاتينية والعربية
      const w = raw.trim();
      if (!w) continue;
      const k = w.toLowerCase();
      if (seen.has(k)) continue;
      seen.add(k);
      out.push(w);
    }
    return out.slice(0, 100); // سقف معقول — قواعد محلية لا تنمو بلا حدود
  }

  // أول كلمة مفتاحية تطابق النص (مطابقة حساسة لحالة الأحرف؟ لا — كلمات بلا حساسية)
  function matchKeyword(text, keywords) {
    if (typeof text !== "string" || !Array.isArray(keywords) || !keywords.length) return null;
    const hay = String(text).toLowerCase();
    for (const w of keywords) {
      const k = String(w).toLowerCase();
      if (k && hay.includes(k)) return w;
    }
    return null;
  }

  // مستخدم مُتجاهل؟ بالمعرّف الرقمي أو الاسم (كلاهما اختياري)
  function isUserIgnored(senderId, senderName, ignoreUsers) {
    if (!Array.isArray(ignoreUsers) || !ignoreUsers.length) return false;
    const ids = ignoreUsers.map((u) => String(u && u.id != null ? u.id : u).trim().toLowerCase()).filter(Boolean);
    const names = ignoreUsers.map((u) => String(u && u.name != null ? u.name : "").trim().toLowerCase()).filter(Boolean);
    if (senderId != null && ids.includes(String(senderId).toLowerCase())) return true;
    if (senderName && names.includes(String(senderName).toLowerCase())) return true;
    return false;
  }

  // قرار الرد التلقائي (ت26): مشغول + داخل ساعات العمل + المرسل مستثنى؟ + فترة تهدئة
  function autoReplyDecision(opts) {
    const {
      busy, senderId, senderName, exceptions = [],
      withinSchedule = true, lastSentAt = 0, now = Date.now(), cooldownMs = 5 * 60 * 1000,
    } = opts || {};
    if (!busy) return false;
    if (senderId != null && exceptions.some((u) => String(u && u.id != null ? u.id : u) === String(senderId))) return false;
    if (senderName && exceptions.some((u) => String(u && u.name != null ? u.name : "") === String(senderName))) return false;
    if (!withinSchedule) return false;
    if (now - (lastSentAt || 0) < (cooldownMs || 0)) return false;
    return true;
  }

  // ساعات العمل بصيغة "HH:MM-HH:MM" (أو فارغ = دائمًا) — دقائق اليوم
  function parseWindow(spec) {
    if (!spec || typeof spec !== "string") return null;
    const m = spec.trim().match(/^(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})$/);
    if (!m) return null;
    const [, h1, m1, h2, m2] = m.map(Number) ? m : [];
    const start = Number(h1) * 60 + Number(m1);
    const end = Number(h2) * 60 + Number(m2);
    if (Number.isNaN(start) || Number.isNaN(end) || start === end) return null;
    if (start < 0 || end > 24 * 60 || Number(h1) > 23 || Number(h2) > 23 || Number(m1) > 59 || Number(m2) > 59) return null;
    return { start, end };
  }
  function withinWindow(minutesOfDay, window) {
    if (!window) return true; // بلا نافذة = دائمًا
    if (window.start < window.end) return minutesOfDay >= window.start && minutesOfDay <= window.end;
    // نافذة تعبر منتصف الليل (22:00-06:00)
    return minutesOfDay >= window.start || minutesOfDay <= window.end;
  }

  // تشفير القواعد محليًا بنمط T1: PBKDF2 + AES-GCM (عبر YijCrypto)
  async function encryptRules(rulesObj, password, deriveKey, encryptJson) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const saltB64 = (typeof btoa !== "undefined" ? btoa(String.fromCharCode(...salt)) : Buffer.from(salt).toString("base64"));
    const key = await deriveKey(password, saltB64);
    const payload = await encryptJson(key, rulesObj);
    return { encrypted: true, salt: saltB64, iterations: 600000, ...payload };
  }
  async function decryptRules(blob, password, deriveKey, decryptJson) {
    if (!blob || !blob.encrypted) return blob || null;
    const key = await deriveKey(password, blob.salt, blob.iterations || 600000);
    return decryptJson(key, blob);
  }

  return {
    parseKeywords, matchKeyword, isUserIgnored,
    autoReplyDecision, parseWindow, withinWindow,
    encryptRules, decryptRules,
  };
});
