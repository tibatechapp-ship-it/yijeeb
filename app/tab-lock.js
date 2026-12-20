// ============================================================
// Yijeeb Tab-Lock — حصرية الرتشة عبر تبويبات المتصفح (W4-م1)
// منع سباق Double Ratchet عند فتح يجيب في تبويبين: تقدّم السلسلة
// (إرسال/استقبال/تأسيس) ينفذ حصريًا لكل محادثة عبر Web Locks API،
// وBroadcastChannel يعلن التبويبات الأخرى بتغيّر الحالة لتعيد قراءتها.
// بديل آمن في البيئات بلا Web Locks (اختبارات Node): تنفيذ مباشر —
// الوحدة دفاعية بحتة؛ غيابها لا يغير السلوك الحالي إطلاقًا.
// تصدير مزدوج: window.YijTabLock في المتصفح، module.exports في Node.
// ============================================================
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijTabLock = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  "use strict";

  const CHANNEL_NAME = "yijeeb-state-sync-v1";
  let bc = null;

  function getChannel() {
    if (bc) return bc;
    // القناة للمتصفح حصرًا: BroadcastChannel في Node موجود لكنه يبقي حلقة
    // الأحداث حية — الاختبارات الخادمية تحتاج القفل لا القناة
    if (typeof BroadcastChannel === "function" && typeof window !== "undefined") {
      try { bc = new BroadcastChannel(CHANNEL_NAME); } catch { bc = null; }
    }
    return bc;
  }

  // نطاق القفل: معرف المحادثة فقط — نص ≤96 وإلا نرفض (بلا استنتاج غريب)
  function safeScope(convId) {
    if (typeof convId !== "string" || !convId || convId.length > 96) return null;
    if (!/^[A-Za-z0-9_-]+$/.test(convId)) return null;
    return "yij-ratchet:" + convId;
  }

  // ينفذ العملية الحساسة لحالة الرتشة حصريًا لكل محادثة عبر كل التبويبات.
  // يعلن للتبويبات الأخرى بعد كل نجاح حتى تعيد قراءة الحالة من مخزنها.
  async function withConversationLock(convId, fn) {
    const scope = safeScope(convId);
    if (!scope || typeof fn !== "function") {
      return typeof fn === "function" ? await fn() : null;
    }

    if (typeof navigator !== "undefined" && navigator.locks && typeof navigator.locks.request === "function") {
      return navigator.locks.request(scope, { mode: "exclusive" }, async () => {
        const result = await fn();
        notifyChange("ratchet_updated", convId);
        return result;
      });
    }

    // fallback للبيئات القديمة أو اختبارات Node — بلا قفل، بلا إشعار
    return fn();
  }

  function notifyChange(kind, convId) {
    const ch = getChannel();
    if (!ch || typeof kind !== "string") return;
    try {
      ch.postMessage({ kind, convId: typeof convId === "string" ? convId : "", ts: Date.now() });
    } catch {
      // تجاهل إغلاق القناة عند الخروج
    }
  }

  function onRemoteChange(handler) {
    const ch = getChannel();
    if (!ch || typeof handler !== "function") return () => {};
    const listener = (ev) => {
      const data = ev && ev.data;
      if (!data || typeof data !== "object" || Array.isArray(data) || typeof data.kind !== "string") return;
      handler(data);
    };
    ch.addEventListener("message", listener);
    return () => ch.removeEventListener("message", listener);
  }

  return { withConversationLock, notifyChange, onRemoteChange, safeScope };
});
