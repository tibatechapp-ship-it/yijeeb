// Yijeeb N11 — بث تجميعي مشفر لقائمة العملاء بضوابط سبام صارمة
// القاعدة الثانية من الخطة حرفيًا: البث يخضع لضوابط سبام صارمة (حد أعضاء، موافقة
// المستلم، حد إرسال) وإلا أُجّل. التنفيذ محلي خالص فوق الإرسال القائم: كل عميل
// يستلم رسالته الخاصة المشفرة بمفتاح محادثته هو — لا نوع خادمي جديد ولا مسار
// إضافي ولا قناة بث ظاهرة للخادم (صفر ميتاداتا: الخادم يرى رسائل DM عادية).
// موافقة المستلم محليًا: سجل «طلب إيقاف» على الجهاز — من طلبه يُسقط من البث
// ولا يُعاد إضافته (نمط الموافقة المرتبطة نفسه).
// تصدير مزدوج: window في المتصفح، module.exports في Node (للاختبارات).
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijBroadcast = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  "use strict";

  // سقوف الضوابط — أصرم من واتساب عمدًا (حد أعضاء + حد إرسال + تهدئة بين البوث)
  const LIST_CAP = 5;                    // حد القوائم — قوائم موجّهة لا جماعات ضغط
  const MEMBER_CAP = 50;                 // حد الأعضاء لكل قائمة (واتساب 256 — نحن نص)
  const MSG_MAX = 500;                   // حد نص البث — رسالة تسويقية مقتضبة
  const NAME_MAX = 40;                   // حد اسم القائمة
  const LIST_ID_MAX = 32;
  const WINDOW_MS = 60 * 1000;           // نافذة حد الإرسال: دقيقة واحدة
  const WINDOW_MAX = 20;                 // أقصى رسائل بث في النافذة — لا فيضان سبام
  const COOLDOWN_MS = 30 * 60 * 1000;    // تهدئة بين بثَّين على القائمة نفسها

  // درس fast-check (جولة 2026-12-16): "valueOf" in {} صحيح عبر سلسلة النموذج الأولي —
  // فعميل بمعرف موروث يبدو مسجل «طلب إيقاف» بلا سبب. كل الخرائط العاملة بلا نموذج
  // أولي وفحص الملكية بـhasOwn حصرًا.
  const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  function plainMap(o) {
    return Object.assign(Object.create(null), o && typeof o === "object" && !Array.isArray(o) ? o : {});
  }

  function newStore() {
    return { lists: [], optOut: plainMap(), sent: plainMap(), seq: 0 };
  }

  // قراءة متسامحة للسجل المخزن — التالف كله يرفض بلا رمي ويبدأ نظيفًا (درس RV-ع3):
  // القوائم المشوهة تُسقط لا تُصلح — لا إسقاط صامت لحقل ثم إطلاق بث على نصف قائمة
  function normalizeStore(v) {
    if (!v || typeof v !== "object" || Array.isArray(v)) return null;
    if (!Array.isArray(v.lists)) return null;
    if (!v.optOut || typeof v.optOut !== "object" || Array.isArray(v.optOut)) return null;
    if (!v.sent || typeof v.sent !== "object" || Array.isArray(v.sent)) return null;
    const out = newStore();
    out.seq = num(v.seq) || 0;
    for (const l of v.lists) {
      if (!l || typeof l !== "object" || Array.isArray(l)) return null;
      if (typeof l.id !== "string" || !l.id || l.id.length > LIST_ID_MAX) return null;
      if (typeof l.name !== "string" || !l.name.trim() || l.name.length > NAME_MAX) return null;
      if (!Array.isArray(l.members)) return null;
      if (num(l.ts) == null) return null;
      const members = [];
      const seen = new Set();
      for (const m of l.members) {
        // العضو نص أو رقم محدود حصرًا — الكائن الشاذ يُسقط السجل كله بلا رمي
        const k = typeof m === "string" ? m : (typeof m === "number" && Number.isFinite(m) ? String(m) : "");
        if (!k || k === "undefined" || k === "null" || seen.has(k)) return null;
        seen.add(k);
        members.push(k);
      }
      if (members.length > MEMBER_CAP) return null;
      out.lists.push({ id: l.id, name: l.name, ts: Number(l.ts), members });
    }
    for (const k of Object.keys(v.optOut)) {
      if (!k || k === "undefined" || k === "null") return null;
      if (num(v.optOut[k]) == null) return null;
      out.optOut[k] = num(v.optOut[k]);
    }
    for (const k of Object.keys(v.sent)) {
      if (!k || num(v.sent[k]) == null) return null;
      out.sent[k] = num(v.sent[k]);
    }
    return out;
  }

  function genListId() {
    return ("b" + Date.now().toString(36) + Math.random().toString(36).slice(2, 10)).slice(0, LIST_ID_MAX);
  }

  function cleanName(name) {
    if (typeof name !== "string") return null;
    const s = name.trim();
    if (!s || s.length > NAME_MAX) return null;
    return s;
  }

  // درس fast-check (جولة 2026-12-16): String({toString:null}) يرمي TypeError —
  // التحويل مقصور على النص والرقم المحدود حصرًا، وكل ما عدا ذلك رفض صامت.
  function normConvId(convId) {
    if (typeof convId === "string") {
      return convId && convId !== "undefined" && convId !== "null" ? convId : null;
    }
    if (typeof convId === "number" && Number.isFinite(convId)) return String(convId);
    return null;
  }

  // درس CI الأحمر (جولة 2026-12-16): Number([[{toString:null}]]) يرمي عبر
  // Array.prototype.toString — أي رقم عامل مقصور على الأعداد والنصوص الرقمية حصرًا،
  // وكل كائن غريب (حتى المصفوفات) رفض صامت بلا تحويل ولا رمي.
  function num(v) {
    if (typeof v === "number") return Number.isFinite(v) ? v : null;
    if (typeof v === "string" && v !== "") {
      const n = Number(v); // النص لا يرمي أبدًا في التحويل الرقمي
      return Number.isFinite(n) ? n : null;
    }
    return null;
  }

  // مفتاح معرف آمن — بديل String(id || "") الذي كان يرمي على الكائنات الشاذة.
  // النص والرقم المحدود حصرًا؛ الفراغ يعني «لا معرف» (رفض موحد في كل المواقع).
  function idKey(v) {
    if (typeof v === "string") return v;
    if (typeof v === "number" && Number.isFinite(v)) return String(v);
    return "";
  }

  function findList(store, listId) {
    if (!store || !Array.isArray(store.lists)) return null;
    return store.lists.find((l) => l && l.id === idKey(listId)) || null;
  }

  // إنشاء قائمة — الرفض عند السقف أو الاسم الفاسد صامت وموثق بالعودة (لا رمي)
  function createList(store, name, now) {
    const cur = normalizeStore(store) || newStore();
    const out = { lists: cur.lists.slice(), optOut: plainMap(cur.optOut), sent: plainMap(cur.sent), seq: cur.seq };
    const n = cleanName(name);
    const t = num(now);
    if (!n || t == null) return { store: out, list: null };
    if (out.lists.length >= LIST_CAP) return { store: out, list: null };
    const list = { id: genListId(), name: n, ts: Math.floor(t), members: [] };
    out.lists.push(list);
    return { store: out, list };
  }

  function deleteList(store, listId) {
    const cur = normalizeStore(store) || newStore();
    const out = { lists: cur.lists.slice(), optOut: plainMap(cur.optOut), sent: plainMap(cur.sent), seq: cur.seq };
    const before = out.lists.length;
    out.lists = out.lists.filter((l) => l.id !== idKey(listId));
    const removed = out.lists.length < before;
    if (removed) delete out.sent[idKey(listId)];
    return { store: out, removed };
  }

  // إضافة عميل — من طلب الإيقاف يُرفض إعادة إدراجه (موافقة المستلم تُحترم محليًا)
  function addMember(store, listId, convId, _now) {
    const cur = normalizeStore(store) || newStore();
    const out = { lists: cur.lists.slice(), optOut: plainMap(cur.optOut), sent: plainMap(cur.sent), seq: cur.seq };
    const list = findList(out, listId);
    const key = normConvId(convId);
    if (!list || !key) return { store: out, added: false, reason: "badId" };
    if (hasOwn(out.optOut, key)) return { store: out, added: false, reason: "optout" };
    if (list.members.indexOf(key) >= 0) return { store: out, added: false, reason: "dup" };
    if (list.members.length >= MEMBER_CAP) return { store: out, added: false, reason: "cap" };
    const idx = out.lists.indexOf(list);
    out.lists[idx] = { ...list, members: list.members.concat(key) };
    return { store: out, added: true, reason: null };
  }

  function removeMember(store, listId, convId) {
    const cur = normalizeStore(store) || newStore();
    const out = { lists: cur.lists.slice(), optOut: plainMap(cur.optOut), sent: plainMap(cur.sent), seq: cur.seq };
    const list = findList(out, listId);
    const key = normConvId(convId);
    if (!list || !key) return { store: out, removed: false };
    const idx = out.lists.indexOf(list);
    const members = list.members.filter((m) => m !== key);
    if (members.length === list.members.length) return { store: out, removed: false };
    out.lists[idx] = { ...list, members };
    return { store: out, removed: true };
  }

  // سجل «طلب إيقاف» — العميل قال «لا ترسل لي»: منع دائم على الجهاز
  function optOutSet(store, convId, now) {
    const cur = normalizeStore(store) || newStore();
    const out = { lists: cur.lists.slice(), optOut: plainMap(cur.optOut), sent: plainMap(cur.sent), seq: cur.seq };
    const key = normConvId(convId);
    const t = num(now);
    if (!key || t == null) return { store: out, changed: false };
    out.optOut[key] = Math.floor(t);
    return { store: out, changed: true };
  }
  function optOutClear(store, convId) {
    const cur = normalizeStore(store) || newStore();
    const out = { lists: cur.lists.slice(), optOut: plainMap(cur.optOut), sent: plainMap(cur.sent), seq: cur.seq };
    const key = normConvId(convId);
    if (!key || !hasOwn(out.optOut, key)) return { store: out, changed: false };
    delete out.optOut[key];
    return { store: out, changed: true };
  }
  function isOptedOut(store, convId) {
    if (!store || !store.optOut || typeof store.optOut !== "object") return false;
    const key = normConvId(convId);
    return !!key && hasOwn(store.optOut, key);
  }

  // خطة البث: الأعضاء يُحلون إلى محادثات DM حقيقية بمفتاح الطرف — من طلب الإيقاف
  // يُخطأ حتى لو أُضيف قديمًا، والغير موجود في المحادثات يُعد غائبًا لا يُرسل له
  function planSend(store, listId, convs, _now) {
    const list = findList(store, listId);
    if (!list || !Array.isArray(convs)) return { list, targets: [], skippedOptOut: 0, missing: 0 };
    const byId = new Map();
    for (const c of convs) {
      if (!c || c.id == null) continue;
      const ck = idKey(c.id);
      if (!ck) continue;
      byId.set(ck, c);
    }
    const targets = [];
    let skippedOptOut = 0;
    let missing = 0;
    for (const m of list.members) {
      const c = byId.get(m);
      if (!c) { missing++; continue; }
      if (isOptedOut(store, m)) { skippedOptOut++; continue; }
      // مسار DM حصرًا بمفتاح طرف معروف — لا مفتاح لا بث (فشل صامت يُعد لا يُرسل)
      if (c.type !== "dm" || !c.peerPublicKey) { missing++; continue; }
      targets.push(c);
    }
    return { list, targets, skippedOptOut, missing };
  }

  // تهدئة القائمة — بث أخير حديث يُجّل البث الجديد (القاعدة الثانية: وإلا أُجّل).
  // غياب المفتاح = لم يُبثّ أصلًا → بلا تهدئة (0 طابع حقيقي لا يخلط مع «أبدًا»)
  function canSend(store, listId, now) {
    if (!store || !store.sent || typeof store.sent !== "object") return { ok: true, waitMs: 0 };
    const t = num(now);
    if (t == null) return { ok: true, waitMs: 0 };
    const key = idKey(listId);
    if (!key || !hasOwn(store.sent, key)) return { ok: true, waitMs: 0 };
    const last = num(store.sent[key]) || 0;
    const waitMs = Math.max(0, last + COOLDOWN_MS - t);
    return { ok: waitMs === 0, waitMs };
  }

  // ===== M1.4 — خيار الإيقاف داخل رسالة البث نفسها وسجل إيقاف موحد =====
  // رسالة البث تحمل نوعًا داخليًا معروفًا {k:"bcast", x} داخل الحاوية المشفرة نفسها —
  // النوع الخارجي يبقى نصًا ثابتًا (صفر ميتاداتا)، والعميل القديم يرى النص كما هو
  // عبر مسار appendText الاحتياطي — توافق ثنائي الاتجاه بلا أي ترقية إلزامية.
  const BCAST_KIND = "bcast";
  const STOP_KIND = "bstop";
  const STOP_VER = 1;

  // مظروف البث — نص مركب مسبقًا عبر composeText (قصّ وتنظيف واحد) وإلا رفض
  function bcastEnv(text) {
    const s = composeText(text);
    if (!s) return null;
    return { k: BCAST_KIND, x: s };
  }

  // مدقق صارم للمظروف الوارد — الشكل الشاذ يرفض ولا يُعرض كبث (يدخل النص الاحتياطي)
  function isBcastEnv(env) {
    if (!env || typeof env !== "object" || Array.isArray(env)) return false;
    if (env.k !== BCAST_KIND) return false;
    if (typeof env.x !== "string") return false;
    const s = env.x.trim();
    if (!s || s.length > MSG_MAX) return false;
    return true;
  }

  // طلب إيقاف من المستلم — حمولة ثابتة بإصدار، وحاملها هو صاحب المحادثة نفسه
  // (الخادم يوثق المرسل على المحادثة، والتشفير الطرف-لطرف يمنع التزييف)
  function stopEnv() {
    return { k: STOP_KIND, v: STOP_VER };
  }

  function isStopEnv(env) {
    if (!env || typeof env !== "object" || Array.isArray(env)) return false;
    return env.k === STOP_KIND && env.v === STOP_VER;
  }

  // سجل الإيقاف الموحد — المصدر الوحيد الذي يقرأه addMember وplanSend معًا:
  // يدويًا من لوحة التاجر أو من طلب المستلم الوارد عبر رسالة البث نفسها.
  // من دخل هذا السجل: يُمنع إعادة إضافته (reason:"optout") ويُستثنى من البث التالي
  // فورًا (skippedOptOut) — دون أي إجراء إضافي ولا أي لمسة للخادم.
  function applyStopRequest(store, convId, now) {
    const cur = normalizeStore(store) || newStore();
    const out = { lists: cur.lists.slice(), optOut: plainMap(cur.optOut), sent: plainMap(cur.sent), seq: cur.seq };
    const key = normConvId(convId);
    const t = num(now);
    if (!key || t == null) return { store: out, changed: false, inLists: 0 };
    const ts = Math.floor(t);
    const existing = hasOwn(out.optOut, key) ? num(out.optOut[key]) : null;
    // أحدث طلب يفوز — السجل يعكس آخر إفاد من المستلم لا أولها
    out.optOut[key] = existing != null && existing > ts ? existing : ts;
    const changed = existing == null || existing !== out.optOut[key];
    let inLists = 0;
    for (const l of out.lists) if (l.members.indexOf(key) >= 0) inLists++;
    return { store: out, changed, inLists };
  }

  // نافذة حد الإرسال — خالصة: النافذة مصفوفة أطوار حية على الجهاز (لا تُخزن)
  function gateWindow(winArr, now) {
    // النافذة أطوار حية — القيم الرقمية حصرًا؛ المصفوفة الشاذة تُسقط عناصرها بلا رمي
    const win = Array.isArray(winArr) ? winArr.map(num).filter((x) => x != null) : [];
    const t = num(now);
    if (t == null) return { ok: false, waitMs: WINDOW_MS, kept: [] };
    const kept = win.filter((x) => x > t - WINDOW_MS && x <= t);
    if (kept.length < WINDOW_MAX) return { ok: true, waitMs: 0, kept };
    const waitMs = Math.max(1, Math.min(...kept) + WINDOW_MS - t);
    return { ok: false, waitMs, kept };
  }

  // نص البث — قصّ وتنظيف واحد قبل التغليف؛ القيمة الغريبة ترفض
  function composeText(text) {
    if (typeof text !== "string") return null;
    const s = text.trim();
    if (!s) return null;
    return s.slice(0, MSG_MAX);
  }

  function recordSend(store, listId, ts) {
    const cur = normalizeStore(store) || newStore();
    const out = { lists: cur.lists.slice(), optOut: plainMap(cur.optOut), sent: plainMap(cur.sent), seq: cur.seq };
    const t = num(ts);
    // التهدئة تُسجَّل لقائمة موجودة حصرًا — معرف خاطئ لا يصنع تهدئة صامتة
    if (!findList(cur, listId) || t == null) return { store: out, recorded: false };
    out.sent[idKey(listId)] = Math.floor(t);
    return { store: out, recorded: true };
  }

  return {
    LIST_CAP, MEMBER_CAP, MSG_MAX, NAME_MAX, LIST_ID_MAX,
    WINDOW_MS, WINDOW_MAX, COOLDOWN_MS,
    BCAST_KIND, STOP_KIND, STOP_VER,
    newStore, normalizeStore, genListId, createList, deleteList,
    addMember, removeMember, optOutSet, optOutClear, isOptedOut,
    planSend, canSend, gateWindow, composeText, recordSend,
    bcastEnv, isBcastEnv, stopEnv, isStopEnv, applyStopRequest,
  };
});
