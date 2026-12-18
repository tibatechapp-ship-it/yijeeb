// Yijeeb N7 — تفاعلات الرسائل داخل الحاوية المشفرة {k} نفسها
// حمولة التفاعل {k:"react", o:{m, e, f}} تُغلف عبر sealEnvelope كأي رسالة —
// النوع الخارجي يبقى نصًا ثابتًا: لا نوع خادمي جديد ولا مسار إضافي (صفر ميتاداتا).
// الرموز من قائمة بيضاء ثابتة (ستة كما في التطبيقات الكبيرة) — لا unicode عشوائي في الحمولة.
// السجل المحلي: تخطيط بعلم معرف رسالة التفاعل (rid) فإعادة التغذية إسناد متسامح،
// والتبديل (نفس المرسل نفس الرمز = إزالة) كما في التطبيقات الكبيرة.
// تصدير مزدوج: window في المتصفح، module.exports في Node (للاختبارات).
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijReactions = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  "use strict";

  // القائمة البيضاء — ثابتة الحرفية بترتيب العرض
  const REACT_EMOJIS = ["👍", "❤️", "😂", "😮", "😢", "🙏"];
  const MID_RE = /^[0-9]{1,32}$/;      // معرف الرسالة الخادمي — رقمي حصرًا
  const SENDER_MAX = 64;
  const CONV_CAP = 200;                // سقف المحادثات المتتبعة
  const MSG_CAP = 300;                 // سقف الرسائل المتتبعة إجمالًا عبر المحادثات

  function isValidEmoji(e) {
    return REACT_EMOJIS.indexOf(e) >= 0;
  }

  // بنّاء حمولة التفاعل — تُغلف عبر sealEnvelope كأي رسالة
  function reactEnv(mid, emoji, sender) {
    const m = keyOf(mid);
    if (!m || !MID_RE.test(m)) return null;
    if (typeof emoji !== "string" || !isValidEmoji(emoji)) return null;
    if (sender == null) return null;
    const s = typeof sender === "number" ? String(sender) : sender;
    if (typeof s !== "string" || !s || s.length > SENDER_MAX) return null;
    return { k: "react", o: { m, e: emoji, f: s } };
  }

  // مدقّق حمولة واردة — يرفض أي شكل غريب فورًا (انضباط isOrderEnv/isCatalogEnv)
  function isReactEnv(env) {
    if (!env || typeof env !== "object" || env.k !== "react") return null;
    const o = env.o;
    if (!o || typeof o !== "object" || Array.isArray(o)) return null;
    if (typeof o.m !== "string" || !MID_RE.test(o.m)) return null;
    if (typeof o.e !== "string" || !isValidEmoji(o.e)) return null;
    const f = typeof o.f === "number" && Number.isFinite(o.f) ? String(o.f) : o.f;
    if (typeof f !== "string" || !f || f.length > SENDER_MAX) return null;
    return { mid: o.m, emoji: o.e, sender: f };
  }

  // خريطة سليمة = كائن غير مصفوفة (فحص موحّد لخلية المحادثة وأجزائها)
  function okMap(v) {
    return !!v && typeof v === "object" && !Array.isArray(v);
  }

  // درس fast-check (جولة 2026-12-16): String({toString:null}) يرمي TypeError —
  // مفتاح المحادثة مقصور على النص والرقم المحدود حصرًا، وكل ما عدا ذلك رفض صامت
  function keyOf(v) {
    if (typeof v === "string") return v || null;
    if (typeof v === "number" && Number.isFinite(v)) return String(v);
    return null;
  }

  function convKey(store, convId) {
    const key = keyOf(convId);
    if (!key) return null;
    // تحصين RV-ع3 + درس fast-check (جولة 2026-12-16): الخلية التالفة تُصلح —
    // كان الحارس يقبل كائنًا ناقص msgs/seen ثم يرمي applyReact على خاصية undefined
    if (!okMap(store[key])) {
      store[key] = { msgs: {}, seen: {} };
      return store[key];
    }
    const cur = store[key];
    if (!okMap(cur.msgs)) cur.msgs = {};
    if (!okMap(cur.seen)) cur.seen = {};
    return cur;
  }

  // تغذية حدث تفاعل — ev = {convId, mid, emoji, sender, rid, ts}
  // التبديل: وجود المرسل بنفس الرمز على الرسالة نفسها = إزالة (كما في التطبيقات الكبيرة).
  // العلم rid يجعل إعادة التغذية إسنادًا متسامحًا لا يقلب التبديل مرتين.
  function applyReact(store, ev) {
    if (!store || typeof store !== "object" || Array.isArray(store)) return null;
    if (!ev || typeof ev !== "object") return null;
    const mid = keyOf(ev.mid);
    if (!mid || !MID_RE.test(mid)) return null;
    if (!isValidEmoji(ev.emoji)) return null;
    const sender = typeof ev.sender === "number" ? String(ev.sender) : ev.sender;
    if (typeof sender !== "string" || !sender || sender.length > SENDER_MAX) return null;
    const ts = Number(ev.ts);
    if (!Number.isFinite(ts)) return null;
    // rid من الخادم رقمي حصرًا — الشواذ تعامل كغياب العلم (إسناد متسامح لا يقلب التبديل)
    const rid = (typeof ev.rid === "string" && ev.rid) || (typeof ev.rid === "number" && Number.isFinite(ev.rid) ? String(ev.rid) : null);
    const c = convKey(store, ev.convId);
    if (!c) return null;
    if (rid != null) {
      if (c.seen[rid]) return c.msgs[mid] || null; // إعادة تغذية — إسناد متسامح
      c.seen[rid] = ts;
      // v4-د11: سقف خريطة seen — كانت تنمو بلا حد في محادثة نشطة لا تُسقط أبدًا
      // (trimReactions يقصّ msgs ولا يمس seen). الإزاحة بالأقدم قيمةً.
      const seenKeys = Object.keys(c.seen);
      if (seenKeys.length > 2 * MSG_CAP) {
        seenKeys.sort((a, b) => c.seen[a] - c.seen[b]);
        for (const k of seenKeys.slice(0, seenKeys.length - MSG_CAP)) delete c.seen[k];
      }
    }
    const rec = c.msgs[mid] || (c.msgs[mid] = { emojis: {}, lastTs: 0 });
    const arr = rec.emojis[ev.emoji] || (rec.emojis[ev.emoji] = []);
    const idx = arr.indexOf(sender);
    if (idx >= 0) {
      arr.splice(idx, 1);
      if (!arr.length) delete rec.emojis[ev.emoji];
    } else {
      arr.push(sender);
    }
    if (!Object.keys(rec.emojis).length) delete c.msgs[mid];
    else rec.lastTs = ts;
    return rec || null;
  }

  // بناء السجل كاملًا من سجل أحداث (يُرتّب زمنيًا داخليًا — الترتيب يحدد التبديل)
  function reactionsFromRecords(records) {
    const out = {};
    if (!Array.isArray(records)) return out;
    const sorted = records
      .filter((r) => r && typeof r === "object")
      .slice()
      .sort((a, b) => (Number(a.ts) || 0) - (Number(b.ts) || 0));
    for (const r of sorted) applyReact(out, r);
    return out;
  }

  // ملخص تفاعلات رسالة — [{e, n, senders}] مرتبة بالعدد ثم ترتيب القائمة البيضاء
  function reactionsFor(store, convId, mid) {
    if (!store || typeof store !== "object") return [];
    const ck = keyOf(convId);
    const mk = keyOf(mid);
    if (!ck || !mk) return [];
    const c = store[ck];
    const rec = c && c.msgs ? c.msgs[mk] : null;
    if (!rec || !rec.emojis) return [];
    const out = [];
    for (const [e, senders] of Object.entries(rec.emojis)) {
      if (!Array.isArray(senders) || !senders.length) continue;
      out.push({ e, n: senders.length, senders });
    }
    out.sort((a, b) => b.n - a.n || REACT_EMOJIS.indexOf(a.e) - REACT_EMOJIS.indexOf(b.e));
    return out;
  }

  // ماذا تفاعلت أنت على رسالة؟ — مجموعة الرموز (لرندرة حالة "mine" على الرقائق)
  function myReactions(store, convId, mid, sender) {
    const set = new Set();
    for (const r of reactionsFor(store, convId, mid)) {
      if (r.senders.indexOf(typeof sender === "number" ? String(sender) : sender) >= 0) set.add(r.e);
    }
    return set;
  }

  // اقتصاص السجل — السقفان معًا: المحادثات (الأقدم نشاطًا) والرسائل (الأقدم نشاطًا إجمالًا)
  function trimReactions(store) {
    if (!store || typeof store !== "object" || Array.isArray(store)) return 0;
    let dropped = 0;
    const ck = Object.keys(store);
    if (ck.length > CONV_CAP) {
      const sorted = ck
        .map((k) => {
          const c = store[k];
          let maxTs = 0;
          if (c && c.msgs) for (const m of Object.values(c.msgs)) maxTs = Math.max(maxTs, m.lastTs || 0);
          return [k, maxTs];
        })
        .sort((a, b) => a[1] - b[1]);
      for (const [k] of sorted.slice(0, ck.length - CONV_CAP)) { delete store[k]; dropped++; }
    }
    // سقف الرسائل عبر كل المحادثات — الأقدم lastTs يسقط أولًا
    const flat = [];
    for (const [ck2, c] of Object.entries(store)) {
      if (!c || !c.msgs) continue;
      for (const [mid, rec] of Object.entries(c.msgs)) flat.push([ck2, mid, rec.lastTs || 0]);
    }
    if (flat.length > MSG_CAP) {
      flat.sort((a, b) => a[2] - b[2]);
      for (const [ck2, mid] of flat.slice(0, flat.length - MSG_CAP)) {
        const c = store[ck2];
        if (c && c.msgs) { delete c.msgs[mid]; dropped++; }
      }
      // تنظيف المحادثات الفارغة
      for (const k of Object.keys(store)) {
        const c = store[k];
        if (c && (!c.msgs || !Object.keys(c.msgs).length)) delete store[k];
      }
    }
    return dropped;
  }

  return {
    REACT_EMOJIS, CONV_CAP, MSG_CAP, SENDER_MAX,
    isValidEmoji, reactEnv, isReactEnv, applyReact,
    reactionsFromRecords, reactionsFor, myReactions, trimReactions,
  };
});
