/* Yijeeb WebXDC bridge — يعمل داخل iframe sandbox (أصل معتم):
   يبني window.webxdc فوق postMessage نحو المضيف، ويعيد توجيه تحديثات
   الحالة الواردة عبر مسار الرسائل المشفر. بلا شبكة ولا تخزين (الأصل
   المعتم يحجبهما) — الحالة كلها من التحديثات المتراكمة. */
(function () {
  "use strict";
  if (window.webxdc) return;
  const pending = []; // {payload, serial} مرتبة بالمسلسل
  const seenSerials = new Set(); // إزالة تكرار دفاعية — التسليم المزدوج يجب ألا يطي الحالة
  const listeners = []; // {cb, seen:Set<serial>}

  function send(msg) {
    msg.__xdc = 1; // علامة البروتوكول — المضيف يرفض كل ما لا يحملها
    try { window.parent.postMessage(msg, "*"); } catch { /* */ }
  }

  window.webxdc = {
    selfAddr: "", selfName: "",
    // واجهة webxdc القياسية (المجموعة الفرعية الموثقة): sendUpdate/setUpdateListener/getAllUpdates
    sendUpdate(update, description) {
      const payload = update && typeof update === "object" && "payload" in update ? update.payload : update;
      send({ type: "send", payload: payload === undefined ? null : payload, desc: String(description || "") });
    },
    setUpdateListener(cb, startSerial) {
      if (typeof cb !== "function") return null;
      const st = { cb, seen: new Set() };
      listeners.push(st);
      // ما تراكم قبل التسجيل يسلَّم فورًا بالترتيب (وبدءًا من startSerial إن طُلب)
      const from = Number(startSerial) > 0 ? Number(startSerial) : 0;
      for (const u of pending) {
        if (u.serial < from || st.seen.has(u.serial)) continue;
        st.seen.add(u.serial);
        st.cb(u);
      }
      return st;
    },
    getAllUpdates() { return Promise.resolve(pending.slice()); },
  };

  window.addEventListener("message", (e) => {
    const d = e && e.data;
    if (!d || d.__xdc !== 1 || e.source !== window.parent) return;
    if (d.type === "init") {
      window.webxdc.selfAddr = String(d.selfAddr || "");
      window.webxdc.selfName = String(d.selfName || "");
      return;
    }
    if (d.type === "updates" && Array.isArray(d.updates)) {
      const fresh = [];
      for (const u of d.updates) {
        if (!u || typeof u.serial !== "number" || seenSerials.has(u.serial)) continue;
        seenSerials.add(u.serial);
        pending.push(u);
        fresh.push(u);
      }
      pending.sort((a, b) => a.serial - b.serial);
      if (!fresh.length) return;
      for (const st of listeners) {
        for (const u of pending) {
          if (st.seen.has(u.serial)) continue;
          st.seen.add(u.serial);
          st.cb(u);
        }
      }
    }
  });

  // إعلان الجاهزية — المضيف يجيب بالتهيئة والتحديثات المخزنة
  send({ type: "ready" });
})();
