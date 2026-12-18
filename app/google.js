/* ============================================================
   G-1: الدخول عبر جوجل — عميل Google Identity Services
   لا يُحمَّل أي سكربت من جوجل إلا بعد تأكيد الخادم أن الميزة مفعّلة
   (GOOGLE_CLIENT_ID مضبوط) — والتخزين مؤجل لطلب المستخدم الفعلي،
   فلا يتتبع جوجل زوّار التطبيق الذين لم يطلبوا الدخول عبره أصلًا.
   ============================================================ */
window.YijGoogle = (() => {
  let gsiReady = null; // وعد يُحل عند جاهزية google.accounts

  function loadConfig() {
    return fetch("/api/auth/google/config")
      .then((r) => r.json())
      .catch(() => ({ enabled: false }));
  }

  function injectGsiScript() {
    if (gsiReady) return gsiReady;
    gsiReady = new Promise((resolve, reject) => {
      const s = document.createElement("script");
      s.src = "https://accounts.google.com/gsi/client";
      s.async = true;
      s.defer = true;
      s.onload = () => resolve();
      s.onerror = () => reject(new Error("gsi_load_failed"));
      document.head.appendChild(s);
    });
    return gsiReady;
  }

  /* يهيئ الزر ويعيد true إن فُعّل، أو false إن كانت الميزة معطلة */
  async function init({ onCredential }) {
    const cfg = await loadConfig();
    if (!cfg || !cfg.enabled || !cfg.clientId) return false;
    if (typeof onCredential !== "function") return false;
    const wrap = document.getElementById("google-btn-wrap");
    if (wrap) wrap.classList.remove("hidden");
    try { await injectGsiScript(); } catch { gsiReady = null; /* v4-د12: فشل مخزن الأبد لا يعلق زر الدخول — إعادة محاولة لاحقة */ if (wrap) wrap.classList.add("hidden"); return false; }
    if (!window.google || !window.google.accounts || !window.google.accounts.id) {
      if (wrap) wrap.classList.add("hidden");
      return false;
    }
    window.google.accounts.id.initialize({
      client_id: cfg.clientId,
      callback: (resp) => {
        if (resp && resp.credential) onCredential(resp.credential);
      },
      auto_select: false,
      use_fedcm_for_prompt: true,
    });
    const host = document.getElementById("google-btn");
    if (host) {
      window.google.accounts.id.renderButton(host, {
        type: "standard",
        theme: "outline",
        size: "large",
        shape: "pill",
        text: "signin_with",
        logo_alignment: "left",
        locale: document.documentElement.lang || "ar",
      });
    }
    return true;
  }

  return { init, loadConfig };
})();
