"use strict";
/* ============================================================
   F7-ت22: WebXDC — تطبيقات مصغرة داخل المحادثة (نمط ArcaneChat المؤكد)
   - iframe sandbox داخل الفقاعة يتشارك الحالة عبر رسائل مشفرة تعبر
     مسار الرسائل نفسه (حقل a/i/p داخل الحاوية المشفرة — الخادم
     يراها نصًا معتمًا كأي رسالة، والنوع الخارجي يبقى "text" فلا
     يتغير السلك ولا يُضيف أي ميتاداتا).
   - التطبيقات المسموحة: حزمة الطرف الأول فقط (سجل APPS أدناه هو
     القائمة المسموحة) — قرار سياسي موثق: لا تحميل حزم .xdc خارجية
     في هذه المرحلة (نموذج النشر يُحسم لاحقًا) — وهذا الأكثر أمانًا.
   - المضيف هنا مسؤوله فقط: السجل، التخزين المؤقت للتحديثات التي
     تسبق إنشاء الإطار، إزالة التكرار بالمسلسل (معرف الرسالة الخادمي)،
     والتحقق من مصدر postMessage (النافذة المرسلة يجب أن تكون إطارًا
     مسجلًا لدينا) — لا eval ولا innerHTML بحمولة أقران.
   - التحديثات لا تصنع فقاعات — تُبتلع صامتًا وتُمرر للإطار المفتوح
     (نمط webxdc: التطبيق يملك منطق الطي، المضيف ينقل فقط).
   ============================================================ */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.YijWebXDC = factory();
})(typeof self !== "undefined" ? self : this, function () {
  // السجل = قائمة التطبيقات المسموحة (حزمة الطرف الأول، ذاتية الاحتواء)
  // M4.3: الأذونات المعلنة لكل تطبيق مدمج — تُعرض في الواجهة قبل التفعيل،
  // وسلامة المصدر مضمونة بالبناء المتحقق (M1.2) والتخزين المسبق للـSW،
  // والتوقيع الرسمي للسجل عبر app/xdc-sign.js (مختبَر في xdc-sign.test.js).
  const APPS = {
    poll: { src: "/webxdc/poll/index.html", icon: "📊", permissions: ["storage", "host-postMessage", "no-network"] },
    list: { src: "/webxdc/list/index.html", icon: "✅", permissions: ["storage", "host-postMessage", "no-network"] },
  };
  const PAYLOAD_MAX = 8192;   // سقف الحمولة بعد التسلسل JSON (نمط الحشو: لا حمولات عملاقة)
  const UPDATES_MAX = 2000;   // سقف التحديثات المخزنة لكل مثيل (إعادة تشغيل محدودة)
  // تحصين H3: سقف مجموعة التكرار — كانت تنمو بلا حد مع كل تحديث مستوعب.
  // التفريغ عند السقف آمن: تطبيقات الطرف الأول طيّة بنمط آخر-كتابة-يفوز
  // (config بحرس، vote بتعيين مباشر) فالإعادة اللاحقة لتحديث قديم لا تفسد الحالة
  const SERIALS_MAX = 20000;
  const INSTANCE_RE = /^[A-Za-z0-9_-]{8,64}$/;

  // convId → Map(instanceId → record)
  const convs = new Map();

  let emit = null; // (env) => void — يضبطه app.js بمسار sealEnvelope الرسمي
  let identity = { id: "", name: "" };

  function setEmit(fn) { emit = typeof fn === "function" ? fn : null; }
  function setIdentity(id, name) { identity = { id: String(id == null ? "" : id), name: String(name == null ? "" : name) }; }
  function isAppEnv(env) {
    return !!env && env.k === "app" && typeof env.a === "string" && Object.prototype.hasOwnProperty.call(APPS, env.a);
  }

  function recordFor(convId, inst, app) {
    let m = convs.get(convId);
    if (!m) { m = new Map(); convs.set(convId, m); }
    let r = m.get(inst);
    if (!r) {
      // v4-د15: سقف المثيلات — سجلات بلا جذر (تحديثات وصلت قبل غلافها أو بعد حذف
      // الجذر) كانت تبقى في الذاكرة طول الجلسة بلا مسار تنظيف. الأقدم بلا جذر يُزاح.
      if (m.size >= 40) {
        for (const [k, v] of m) if (v.rootMsgId == null) { m.delete(k); break; }
      }
      r = { app, inst, updates: [], serials: new Set(), frames: [], rootMsgId: null };
      m.set(inst, r);
    }
    return r;
  }

  function safePost(frame, msg) {
    try { frame.postMessage(msg, "*"); } catch { /* إطار ميت — تجاهل */ }
  }

  // إطلاق مثيل جديد: الغلاف الجذري بلا حمولة — التطبيق نفسه يتكون عبر أول تحديث منه
  function launch(appId) {
    if (!Object.prototype.hasOwnProperty.call(APPS, appId)) return null;
    const bytes = new Uint8Array(16);
    if (typeof crypto !== "undefined" && crypto.getRandomValues) crypto.getRandomValues(bytes);
    else if (typeof require === "function") require("crypto").randomFillSync(bytes);
    else for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
    const rnd = [...bytes].map((b) => b.toString(36).padStart(2, "0")).join("").slice(0, 32);
    return { k: "app", a: appId, i: rnd };
  }

  // استيعاب غلاف وصل عبر مسار الرسائل — يعيد "card" (جذري يرسم بطاقة) أو
  // "update" (تحديث يُبتلع صامتًا ويُمرر للإطار) أو null (غير تابع للمضيف)
  function ingest(convId, env, msgId) {
    if (!isAppEnv(env) || !INSTANCE_RE.test(String(env.i || ""))) return null;
    const inst = String(env.i);
    const r = recordFor(convId, inst, env.a);
    if (env.p === undefined || env.p === null) {
      // الجذري: بداية المثيل — معرف رسالته يثبت المثيل (حذفه يميت المثيل)
      if (r.rootMsgId == null) r.rootMsgId = msgId;
      return "card";
    }
    const serial = Number(msgId);
    if (!Number.isFinite(serial) || serial <= 0) return null;
    const fresh = !r.serials.has(serial);
    if (fresh) {
      // التفريغ بعد فحص fresh لا قبله — فحص التكرار لا يتأثر بالحد
      if (r.serials.size >= SERIALS_MAX) r.serials.clear();
      r.serials.add(serial);
      const upd = { payload: env.p, serial };
      r.updates.push(upd);
      if (r.updates.length > UPDATES_MAX) r.updates.shift();
      for (const f of r.frames) safePost(f, { __xdc: 1, type: "updates", updates: [upd] });
    }
    return "update";
  }

  // تسجيل إطار بطاقة (بعد إنشاء iframe) — تهيئة فورية، والجسر يعيد طلبها عبر "ready"
  function attach(convId, env, frame) {
    if (!isAppEnv(env) || !frame) return false;
    const r = recordFor(convId, String(env.i), env.a);
    if (!r.frames.includes(frame)) r.frames.push(frame);
    initFrame(r, frame);
    flush(r, frame);
    return true;
  }

  function initFrame(r, frame) {
    safePost(frame, {
      __xdc: 1, type: "init", app: r.app, instance: r.inst,
      selfAddr: identity.id, selfName: identity.name,
    });
  }

  function flush(r, frame) {
    if (r.updates.length) safePost(frame, { __xdc: 1, type: "updates", updates: r.updates.slice() });
  }

  // جسر postMessage من إطارات التطبيقات — المصدر يجب أن يكون إطارًا مسجلًا لدينا
  function handleMessage(event) {
    const d = event && event.data;
    if (!d || d.__xdc !== 1 || typeof d.type !== "string") return;
    let rec = null;
    for (const m of convs.values()) {
      for (const r of m.values()) {
        if (r.frames.includes(event.source)) { rec = r; break; }
      }
      if (rec) break;
    }
    if (!rec) return; // مصدر غير مسجل — تجاهل صامت
    if (d.type === "ready") { initFrame(rec, event.source); flush(rec, event.source); return; }
    if (d.type === "send" && emit) {
      let json;
      try { json = JSON.stringify(d.payload); } catch { return; }
      if (typeof json !== "string" || json.length > PAYLOAD_MAX) return;
      emit({ k: "app", a: rec.app, i: rec.inst, p: d.payload });
    }
  }

  // حذف الرسالة الجذرية يميت المثيل (تحديثاته تظل في التاريخ لكن بلا إطار يعرضها)
  function removeMessage(convId, msgId) {
    const m = convs.get(convId);
    if (!m || msgId == null) return;
    for (const [inst, r] of m.entries()) {
      if (r.rootMsgId != null && String(r.rootMsgId) === String(msgId)) m.delete(inst);
    }
  }

  function clearConv(convId) { convs.delete(convId); }
  function recordsFor(convId) { return convs.get(convId) || new Map(); }

  return {
    APPS, setEmit, setIdentity, isAppEnv, launch, ingest, attach,
    handleMessage, removeMessage, clearConv, recordsFor,
    PAYLOAD_MAX, INSTANCE_RE, SERIALS_MAX,
  };
});
