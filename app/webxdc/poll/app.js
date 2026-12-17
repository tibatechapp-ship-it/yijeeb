/* تطبيق الاستفتاء — منطق الطي والعرض (خارجي احترامًا لـ CSP script-src 'self').
   الحالة مطوية من التحديثات — المضيف ينقل فقط والتطبيق يملك منطق الطي. */
(function () {
  "use strict";
  // YJ-15 (CodeQL remote-property-injection): أصوات بلا نموذج أولي — مفتاح
  // "__proto__" من رسالة تصويت يبقى خاصية بيانات عادية لا يلوث Object.prototype
  const state = { config: null, votes: Object.create(null) };
  const byId = (id) => document.getElementById(id);

  // YJ-15b (CodeQL remote-property-injection): قائمة سماح صريحة لمفتاح الصوت —
  // نفس قاعدة تطبيق القائمة (KEY_OK) قبل أي كتابة بأصل من رسالة
  const KEY_OK = /^[A-Za-z0-9_-]{1,64}$/;

  function fold(u) {
    const p = u && u.payload;
    if (!p || typeof p !== "object") return;
    if (p.type === "config" && !state.config && typeof p.q === "string" && p.q.trim() && Array.isArray(p.opts) && p.opts.length >= 2 && p.opts.length <= 6) {
      state.config = { q: p.q.trim(), opts: p.opts.map((o) => String(o).trim()).filter(Boolean).slice(0, 6), by: String(p.by || "") };
    } else if (p.type === "vote" && state.config) {
      const v = String(p.v || "");
      const o = Number(p.o);
      if (KEY_OK.test(v) && Number.isInteger(o) && o >= 0 && o < state.config.opts.length) state.votes[v] = o;
    }
  }

  function render() {
    if (!state.config) { byId("setup").style.display = ""; byId("poll").style.display = "none"; return; }
    byId("setup").style.display = "none";
    byId("poll").style.display = "";
    byId("poll-q").textContent = state.config.q;
    const voters = Object.keys(state.votes);
    const box = byId("poll-opts");
    box.innerHTML = "";
    state.config.opts.forEach((label, i) => {
      const n = voters.filter((v) => state.votes[v] === i).length;
      const wrap = document.createElement("div");
      const row = document.createElement("div");
      row.className = "opt" + (window.webxdc.selfAddr && state.votes[window.webxdc.selfAddr] === i ? " mine" : "");
      const b = document.createElement("b"); b.textContent = label;
      const c = document.createElement("span"); c.className = "cnt"; c.textContent = String(n);
      const vote = document.createElement("button"); vote.type = "button"; vote.textContent = "تصويت";
      vote.onclick = () => window.webxdc.sendUpdate({ type: "vote", v: window.webxdc.selfAddr, o: i }, "vote");
      row.append(b, c, vote);
      const barRow = document.createElement("div"); barRow.className = "bar-row";
      const bar = document.createElement("div"); bar.className = "bar";
      bar.style.width = (voters.length ? Math.round((n / voters.length) * 100) : 0) + "%";
      barRow.appendChild(bar);
      wrap.appendChild(row);
      wrap.appendChild(barRow);
      box.appendChild(wrap);
    });
    byId("poll-meta").textContent = voters.length + " مصوّت — يمكنك تغيير تصويتك";
  }

  byId("more-o").onclick = () => {
    const box = byId("opts-box");
    if (box.children.length >= 6) return;
    const inp = document.createElement("input");
    inp.className = "o"; inp.maxLength = 80;
    inp.placeholder = "الخيار " + (box.children.length + 1);
    box.appendChild(inp);
  };
  byId("publish").onclick = () => {
    const q = byId("q").value.trim();
    const opts = [...document.querySelectorAll("#opts-box .o")].map((el) => el.value.trim()).filter(Boolean);
    if (!q || opts.length < 2) { byId("err").textContent = "اكتب السؤال وخيارين على الأقل"; return; }
    byId("err").textContent = "";
    window.webxdc.sendUpdate({ type: "config", q: q, opts: opts, by: window.webxdc.selfAddr }, "poll config");
  };

  window.webxdc.setUpdateListener((u) => { fold(u); render(); });
  window.webxdc.getAllUpdates().then((all) => { all.forEach(fold); render(); });
  render();
})();
