// Yijeeb N2/N3/N4 — وضع التاجر: رسالة حالة الطلب + لوحة التاجر المحلية + تذكير غير المُجاب
// كل شيء محلي خالص: حمولة الطلب داخل الحاوية المشفرة {k} (النوع الخارجي يبقى نصًا)،
// والسجل والإحصاءات تُحسب على جهاز التاجر ولا تعبر الخادم إطلاقًا (صفر ميتاداتا حتى في الأعمال).
// تصدير مزدوج: window في المتصفح، module.exports في Node (للاختبارات).
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijMerchant = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  "use strict";

  // ن2: سلسلة حالات الطلب — استُلم ← يُجهَّز ← في الطريق ← تم التسليم (أحادية الاتجاه)
  const ORDER_STATES = ["received", "preparing", "onway", "delivered"];
  const ORDER_TERMINAL = "delivered";

  function stateIndex(name) {
    return ORDER_STATES.indexOf(String(name || ""));
  }
  function isValidState(name) {
    return stateIndex(name) >= 0;
  }
  // الحالة التالية — «تم التسليم» حالة نهائية بلا تالية
  function nextState(name) {
    const i = stateIndex(name);
    if (i < 0 || i >= ORDER_STATES.length - 1) return null;
    return ORDER_STATES[i + 1];
  }

  // بنّاء حمولة الطلب المشفرة — تُغلف عبر sealEnvelope كأي رسالة، ولا نوع خادمي جديد.
  // عقد الجولة الأولى (موثق بخص1): كل نص ≤64 مقبول — تضييق الحروف كان يكسر العقد.
  // فئة النموذج الأولي (جولة 2026-12-16) عولجت في طبقة السجل بدلها: applyEvent
  // يقرأ بـhasOwn ويكتب بـdefineProperty فلا مفتاح نصي يفسد الخريطة مهما كان.
  const SID_MAX = 64;
  const NOTE_MAX = 200;
  function orderEnv(sid, stateName, note) {
    if (!sid || typeof sid !== "string" || sid.length > SID_MAX) return null;
    if (!isValidState(stateName)) return null;
    const o = { sid, s: stateName };
    if (typeof note === "string" && note.trim()) o.n = note.trim().slice(0, NOTE_MAX);
    return { k: "order", o };
  }
  // مدقّق حمولة واردة — يرفض أي شكل غريب فورًا (لا يُغذّي السجل إلا ما هو طلب سليم)
  function isOrderEnv(env) {
    if (!env || typeof env !== "object" || env.k !== "order") return null;
    const o = env.o;
    if (!o || typeof o !== "object" || Array.isArray(o)) return null;
    if (!o.sid || typeof o.sid !== "string" || o.sid.length > SID_MAX) return null;
    if (!isValidState(o.s)) return null;
    const out = { sid: o.sid, state: o.s };
    if (typeof o.n === "string" && o.n) out.note = o.n.slice(0, NOTE_MAX);
    return out;
  }

  // ن3/ن4: السجل المحلي — مخفّض أحداث خالص. مدخل واحد لكل طلب، الحالة تتقدم أحاديًا،
  // وإعادة التغذية بنفس الحدث لا تغيّر شيئًا (إسناد متسامح مع إعادة الرندر).
  const LEDGER_CAP = 500;      // سقف الطلبات — لا نمو بلا حدود (نمط سقوف الرتشة)
  const HISTORY_CAP = 12;      // سقف سجل التحولات لكل طلب
  const ORDER_DEFAULT_SLA_MS = 60 * 60 * 1000; // درس «وين الطلب ياعم» — العميل يتخلى خلال ساعة

  function emptyEntry(sid, ev) {
    return {
      sid,
      convId: ev && ev.convId != null ? ev.convId : null,
      createdAt: null,      // أول «استُلم» — إنشاء الطلب
      selfCreated: null,    // من أنشأه: true إن كان أول حدث من جهازي (طلب صادر)
      state: "received",
      stateTs: null,
      firstTouchTs: null,   // أول حدث من جهازي بعد الإنشاء = أول رد فعلي
      history: [],
    };
  }

  function applyEvent(ledger, ev) {
    if (!ledger || typeof ledger !== "object" || Array.isArray(ledger)) return null;
    if (!ev || typeof ev !== "object") return null;
    const o = isOrderEnv({ k: "order", o: { sid: ev.sid, s: ev.state, n: ev.note } });
    if (!o) return null;
    const ts = Number(ev.ts);
    if (!Number.isFinite(ts)) return null;
    const mine = !!ev.mine;
    const key = o.sid;
    // درس fast-check (جولة 2026-12-16، فئة النموذج الأولي): ledger[key] بلا hasOwn
    // يقرأ موروث النموذج الأولي (valueOf/constructor) فيلوث السجل، وledger["__proto__"]
    // = x يضبط النموذج بدل أن يضيف مفتاحًا — القراءة بـhasOwn حصرًا والكتابة
    // بـdefineProperty فكل معرف نصي يصير مدخلًا ملكيًا بلا استثناء
    let entry = Object.prototype.hasOwnProperty.call(ledger, key) ? ledger[key] : null;
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      entry = emptyEntry(key, ev);
      Object.defineProperty(ledger, key, { value: entry, writable: true, enumerable: true, configurable: true });
    }
    if (entry.convId == null && ev.convId != null) entry.convId = ev.convId;
    entry.history.push({ s: o.state, ts, mine });
    if (entry.history.length > HISTORY_CAP) entry.history = entry.history.slice(-HISTORY_CAP);

    if (o.state === "received") {
      // الإنشاء: أول حدث «استُلم» هو صاحب التوقيت — ما بعده تكرار لا يغيّر شيئًا
      if (entry.createdAt == null) {
        entry.createdAt = ts;
        entry.selfCreated = mine;
        entry.stateTs = ts;
      } else if (ts < entry.createdAt) {
        entry.createdAt = ts;
        entry.selfCreated = mine;
      }
    } else {
      // التقدم أحادي الاتجاه — لا تراجع ولا شرطة مكررة
      if (stateIndex(o.state) > stateIndex(entry.state)) {
        entry.state = o.state;
        entry.stateTs = ts;
      }
    }
    // أول رد فعلي من جهازي: أي حدث لاحق للإنشاء في طلب وصل من العميل.
    // الطلب الصادر من جهازي (selfCreated) لا يُقاس عليه زمن رد — لا أحد يطاردني.
    if (mine && entry.createdAt != null && entry.firstTouchTs == null && entry.selfCreated === false) {
      entry.firstTouchTs = ts;
    }
    return entry;
  }

  // بناء سجل كامل من سجل أحداث مرتب زمنيًا (أو يُرتّب هنا)
  function ordersFromRecords(records) {
    const ledger = {};
    if (!Array.isArray(records)) return ledger;
    const sorted = records
      .filter((r) => r && typeof r === "object")
      .slice()
      .sort((a, b) => (Number(a.ts) || 0) - (Number(b.ts) || 0));
    for (const r of sorted) applyEvent(ledger, r);
    return ledger;
  }

  function dayStartOf(now) {
    const d = new Date(Number(now));
    if (Number.isNaN(d.getTime())) return 0;
    d.setHours(0, 0, 0, 0);
    return d.getTime();
  }

  // ن3: إحصاءات التاجر — كلها من السجل المحلي، بلا أي نداء شبكي
  function merchantStats(ledger, opts) {
    const now = opts && Number.isFinite(Number(opts.now)) ? Number(opts.now) : Date.now();
    const start = dayStartOf(now);
    const entries = ledger && typeof ledger === "object" ? Object.values(ledger).filter(Boolean) : [];
    const ordersToday = entries.filter((e) => e.createdAt != null && e.createdAt >= start).length;
    const unanswered = entries
      .filter((e) => e.createdAt != null && e.selfCreated === false && e.state === "received" && e.firstTouchTs == null)
      .sort((a, b) => a.createdAt - b.createdAt)
      .map((e) => ({ sid: e.sid, convId: e.convId, createdAt: e.createdAt, waitingMs: Math.max(0, now - e.createdAt) }));
    const measured = entries.filter((e) => e.createdAt != null && e.firstTouchTs != null && e.selfCreated === false);
    const avgFirstReplyMs = measured.length
      ? Math.round(measured.reduce((s, e) => s + (e.firstTouchTs - e.createdAt), 0) / measured.length)
      : null;
    const deliveredToday = entries.filter((e) => e.state === ORDER_TERMINAL && e.stateTs != null && e.stateTs >= start).length;
    return {
      ordersToday,
      unanswered,
      unansweredCount: unanswered.length,
      avgFirstReplyMs,
      repliesMeasured: measured.length,
      deliveredToday,
    };
  }

  // ن4: المتأخرات — طلبات بلا أول رد فعل تجاوزت زمن الاتفاق (SLA افتراضي ساعة)
  function dueFollowups(ledger, opts) {
    const now = opts && Number.isFinite(Number(opts.now)) ? Number(opts.now) : Date.now();
    const slaMs = opts && Number.isFinite(Number(opts.slaMs)) ? Number(opts.slaMs) : ORDER_DEFAULT_SLA_MS;
    const s = merchantStats(ledger, { now });
    return s.unanswered.filter((u) => u.waitingMs >= slaMs);
  }

  // اقتصاص السجل للسقف — الأقدم إنشاءً يُسقط أولًا
  function trimLedger(ledger) {
    if (!ledger || typeof ledger !== "object") return 0;
    const keys = Object.keys(ledger);
    if (keys.length <= LEDGER_CAP) return 0;
    const sorted = keys
      .map((k) => [k, ledger[k] && ledger[k].createdAt != null ? ledger[k].createdAt : 0])
      .sort((a, b) => a[1] - b[1]);
    let dropped = 0;
    for (const [k] of sorted.slice(0, keys.length - LEDGER_CAP)) {
      delete ledger[k];
      dropped++;
    }
    return dropped;
  }

  return {
    ORDER_STATES,
    ORDER_TERMINAL,
    ORDER_DEFAULT_SLA_MS,
    LEDGER_CAP,
    HISTORY_CAP,
    SID_MAX,
    NOTE_MAX,
    stateIndex,
    isValidState,
    nextState,
    orderEnv,
    isOrderEnv,
    emptyEntry,
    applyEvent,
    ordersFromRecords,
    merchantStats,
    dueFollowups,
    trimLedger,
    dayStartOf,
  };
});
