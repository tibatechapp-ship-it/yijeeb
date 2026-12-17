/* تطبيق القائمة المشتركة — منطق الطي والعرض (خارجي احترامًا لـ CSP script-src 'self'). */
(function () {
  "use strict";
  // YJ-15 (CodeQL remote-property-injection / prototype-polluting-assignment):
  // حالة بلا نموذج أولي — مفتاح "__proto__" وارد من رسالة يبقى خاصية بيانات عادية
  const state = Object.create(null); // id → {text, done, by}
  const byId = (id) => document.getElementById(id);
  // YJ-15b (CodeQL remote-property-injection): قائمة سماح صريحة لمفاتيح الحالة —
  // حرف ألفائي-رقمي أو شرطة أو سطر سفلي حصرًا بسقف 64. النموذج الأولي الخالي
  // (Object.create(null)) تحصين حقيقي، لكن التحقق الصريح هو الحاجز الذي يعترف
  // به التحليل ويقطع الشك على أي خريطة مستقبلية
  const KEY_OK = /^[A-Za-z0-9_-]{1,64}$/;

  function fold(u) {
    const p = u && u.payload;
    if (!p || typeof p !== "object") return;
    if (p.type === "add" && typeof p.id === "string" && KEY_OK.test(p.id) && typeof p.text === "string" && p.text.trim()) {
      state[p.id] = { text: p.text.trim(), done: false, by: String(p.by || "") };
    } else if (p.type === "toggle" && typeof p.id === "string" && KEY_OK.test(p.id) && state[p.id]) {
      state[p.id].done = !state[p.id].done;
    } else if (p.type === "del" && typeof p.id === "string" && KEY_OK.test(p.id) && state[p.id]) {
      delete state[p.id];
    }
  }

  function render() {
    const box = byId("items");
    box.innerHTML = "";
    const ids = Object.keys(state);
    ids.forEach((id) => {
      const it = state[id];
      const row = document.createElement("div");
      row.className = "item" + (it.done ? " done" : "");
      const chk = document.createElement("button"); chk.type = "button"; chk.textContent = it.done ? "✓" : "○";
      chk.onclick = () => window.webxdc.sendUpdate({ type: "toggle", id: id }, "toggle");
      const b = document.createElement("b"); b.textContent = it.text;
      const x = document.createElement("button"); x.type = "button"; x.className = "x"; x.textContent = "✕";
      x.onclick = () => window.webxdc.sendUpdate({ type: "del", id: id }, "delete");
      row.append(chk, b, x);
      box.appendChild(row);
    });
    const done = ids.filter((i) => state[i].done).length;
    byId("meta").textContent = ids.length ? done + " / " + ids.length + " مكتملة" : "لا مهمات بعد — أضف أول مهمة";
  }

  byId("add").onclick = () => {
    const txt = byId("txt").value.trim();
    if (!txt) return;
    byId("txt").value = "";
    const bytes = new Uint8Array(8);
    crypto.getRandomValues(bytes);
    const id = [...bytes].map((b) => b.toString(36).padStart(2, "0")).join("");
    window.webxdc.sendUpdate({ type: "add", id: id, text: txt, by: window.webxdc.selfAddr }, "add item");
  };
  byId("txt").addEventListener("keydown", (e) => { if (e.key === "Enter") byId("add").click(); });

  window.webxdc.setUpdateListener((u) => { fold(u); render(); });
  window.webxdc.getAllUpdates().then((all) => { all.forEach(fold); render(); });
  render();
})();
