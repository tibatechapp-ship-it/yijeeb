// ============================================================
// Yijeeb Prekeys — طبقة تخزين وتزويد المفاتيح المسبقة (ADR-006)
// المستخرجة من app/app.js (ADR-010 م2: الحزمة 8 — النصف الأول)
//
// عقد الوحدة: تخزين الخصوصيات (خزنة مشفرة إن مفتوحة وإلا نصيًا بقاعدة
// قابلة للترحيل)، مفتاح توقيع الحساب، تزويد دفعة SPK/OPK ورفعها ملفوفة
// لكل جهاز نشط، وجلب bundle الند وإحضار خصوصية غائبة من غلافها.
// التغذية صريحة عبر init({ state, api, ensureDeviceKeypair }) — بلا
// حالة عالمية للوحدة نفسها (مطابق لجرد ADR-010: «بارامترات صريحة»).
// نواة الأغلفة والرتشة (tryEstablishX3DH وما بعدها) بقيت في app.js —
// مرشحة للمرحلة التالية بعد فصل ذاكرة الحالة (جرد حزمة 8).
// النمط: UMD كما في util-core.js — window.YijPrekeys في المتصفح،
// module.exports في node (tests/prekeys-module.test.js يثبتها).
//
// مراجعة الدمج 2026-12-21: الأجسام مأخوذة من app.js الحالي على main
// بعقودها اللاحقة كاملة — fetchPeerBundle يرمي عند فشل النقل (عقد P0
// «لا خفض صامت» — عقد tests/x3dh-fail-closed.test.js)، وstoreSet يرفض
// كتابة سجل الاستلام rk نصًا خارج الخزنة (CR-007/P1-4).
// ============================================================
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijPrekeys = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  let D = null; // { state, api, ensureDeviceKeypair } — تُضبط مرة عبر init()

  function init(deps) {
    D = deps;
    return mod;
  }

  function mod_api(path, opts) { return D.api(path, opts); }

  // الخصوصيات تُخزن في الخزنة المشفرة إن مفتوحة، وإلا تخزينًا نصيًا بقاعدة قابلة للترحيل
  // (البادئة yijeeb-dr-pk تدخل في ترحيل vaultMigrateIn تلقائيًا). المفتاح المُستهلك (OPK)
  // يُحذف من الذخيرة فور التأسيس — لا استخدام ثانٍ أبدًا حتى لو أعيد فتح الرسالة.
  const PK_LS_PREFIX = "yijeeb-dr-pk:";
  async function prekeyStoreGet(name) {
    if (typeof YijVault !== "undefined" && YijVault.isUnlocked()) {
      try { const v = await YijVault.get("pkitem:" + name); if (v != null) return v; } catch { /* سقوط للنصي */ }
    }
    try { const raw = localStorage.getItem(PK_LS_PREFIX + name); return raw ? JSON.parse(raw) : null; } catch { return null; }
  }
  async function prekeyStorePut(name, val) {
    if (typeof YijVault !== "undefined" && YijVault.isUnlocked()) {
      try { await YijVault.put("pkitem:" + name, val); return; } catch { /* سقوط للنصي */ }
    }
    try { localStorage.setItem(PK_LS_PREFIX + name, JSON.stringify(val)); } catch { /* فشل التخزين لا يمنع التشفير */ }
  }
  async function prekeyStoreDel(name) {
    if (typeof YijVault !== "undefined") { try { await YijVault.remove("pkitem:" + name); } catch { /* */ } }
    try { localStorage.removeItem(PK_LS_PREFIX + name); } catch { /* */ }
  }
  // سجلات المرسل/الاستلام عبر وعاء واحد مع الخزنة (ADR-007) — ترتيب متماثل مع الرتشة
  // W5.5 (CR-007 — الإغلاق الكامل): حارس mk عند حد التخزين نفسه — أي عنصر في سجل
  // المرسل `yijeeb-dr-mk:*` يحمل مفتاح رسالة نصيًا (mk) يُختم إلى `mkw` (تغليفة
  // ECDH بنفس شكل عناصر d: wk/iv/spk لمفتاح جهاز المرسل) قبل أي كتابة — خزنة
  // مفتوحة أو مقفلة — فلا يوجد mk نصي على القرص أبدًا، وعند القراءة يُفك التغليفة
  // بمفتاح الجهاز (IndexedDB خارج الخزنة) فيبقى عقد app.js كما هو بلا تعديل
  // (find على t/n/dh وdecryptWithStoredMk(hit.mk)). الحارس عند الحد أقوى من
  // تعديل مسار الإرسال: أي كود مستقبلي ينسى الختم يلقطه الحارس تلقائيًا.
  const MK_LOG_PREFIX = /^yijeeb-dr-mk:/;
  async function storeGet(name) {
    if (typeof YijVault !== "undefined" && YijVault.isUnlocked()) {
      try { const v = await YijVault.get(name); if (v != null) return await mkRead(v); } catch { /* */ }
    }
    try { const raw = localStorage.getItem(name); return raw ? await mkRead(JSON.parse(raw)) : null; } catch { return null; }
  }
  // القراءة: عنصر بتغليفة mkw يُفك ويُعاد لحامل mk نصيًا في الذاكرة فقط (توافق
  // عقد app.js: find على t/n/dh وdecryptWithStoredMk(hit.mk)) مع الإبقاء على
  // mkw للكتابة التالية بلا ختم جديد؛ فشل الفك بلا مفتاح الجهاز = عنصر بلا mk
  // (فشل مغلق — لا سقوط لنص من mkw). العنصر النصي القديم (قبل W5.5) يُعاد كما
  // هو ثم يُختم تلقائيًا عند أول كتابة تالية (الهجرة مدمجة في الكتابة).
  async function mkRead(val) {
    if (!Array.isArray(val)) return val;
    for (const e of val) {
      if (!e || typeof e !== "object" || !e.mkw) continue;
      const mk = await mkOpen(e);
      if (mk) e.mk = mk; // في الذاكرة حصرًا — القرص يحمل mkw حصرًا
    }
    return val;
  }
  async function storeSet(name, val) {
    if (MK_LOG_PREFIX.test(name)) val = await mkWrite(val);
    if (typeof YijVault !== "undefined" && YijVault.isUnlocked()) {
      try { await YijVault.put(name, val); return; } catch { /* */ }
    }
    // KWAEN-4 (CR-007/P1-4 — مُغلَق بالكامل في W5.5): سجل الاستلام (rk) لا يُكتب نصًا
    // خارج الخزنة (قرار PR #47)، وسجل المرسل (mk) يُختم إلى تغليفة جهاز المرسل
    // قبل الكتابة (mkw) فلا يُفك إلا بمفتاح الجهاز الخاص في IndexedDB.
    // W5.2 (دليل حي 2026-12-21): تجربة «ذاكرة جلسة متطايرة لmk» أُبعدت —
    // smoke.e2e.js:265-273 (عقد الاستمرارية) يعيد تحميل الطرفين ويطالب بفك
    // التاريخ كاملًا بخزنة مقفلة، فذاكرة RAM تحمي الصدى الحي فقط وتكسر عقد
    // التاريخ بعد التحميل — والحارس عند الحد هنا يحفظ العقدَين معًا: لا نص على
    // القرص، والتاريخ يُفك بعد التحميل بمفتاح الجهاز.
    if (/^yijeeb-dr-rk:/.test(name)) {
      try { console.debug("[vault] rk log write skipped — vault locked:", name.slice(0, 18)); } catch { /* */ }
      return;
    }
    try { localStorage.setItem(name, JSON.stringify(val)); } catch { /* */ }
  }
  // الكتابة: أي عنصر يحمل mk نصيًا يُختم إلى mkw قبل أي مسار تخزين (خزنة أو
  // localStorage) — العنصر المقروء للتو يملك mkw فيُعاد بلا mk وبلا ختم جديد
  // (بلا تكلفة ECDH متكررة)، والعنصر القديم النصي (قبل W5.5) يُختم مرة واحدة
  // ثم لا يعود نصًا. بلا مفتاح جهاز لا يُكتب mk نصيًا احتياطيًا إطلاقًا —
  // يبقى العنصر بحقله الوصفي حصرًا (فشل مغلق).
  async function mkWrite(val) {
    if (!Array.isArray(val)) return val;
    const out = [];
    for (const e of val) {
      if (!e || typeof e !== "object") { out.push(e); continue; }
      if (e.mkw && typeof e.mkw === "object") {
        const o = Object.assign({}, e); delete o.mk; out.push(o); continue;
      }
      if (typeof e.mk === "string" && e.mk) {
        const w = await mkSeal(e.mk);
        const o = { t: e.t, n: e.n, dh: e.dh };
        if (w) o.mkw = w; // فشل مغلق: بلا مفتاح جهاز يبقى العنصر الوصفي فقط
        out.push(o); continue;
      }
      out.push(e);
    }
    return out;
  }
  // W5.5 (CR-007 — الإغلاق الكامل): تغليفة مفتاح الرسالة لمفتاح جهاز المرسل.
  // النمط نفسه المستخدم في حقل d للأجهزة (YijFanout.buildEntry: wk/iv/spk) لكن
  // الهدف هنا هو جهاز المرسل ذاته، فلا يُفتح السجل المحلي إلا بمفتاح الجهاز
  // الخاص (IndexedDB — خارج الخزنة، لذا يبقى قابلًا للفك بخزنة مقفلة).
  // الفشل مغلق: لا مفتاح جهاز = لا ختم (لا نص احتياطي أبدًا).
  async function mkSeal(mk) {
    try {
      if (typeof mk !== "string" || !mk) return null;
      const devKp = await D.ensureDeviceKeypair();
      if (!devKp || !devKp.privateKey || !devKp.publicKey) return null;
      const w = await YijCrypto.wrapForDevice(devKp.privateKey, devKp.publicKey, devKp.publicKey, mk);
      const e = { wk: w.wrapped_key, iv: w.iv, spk: w.sender_public_key };
      if (w.f === "dpqw1" && w.kc) { e.f = w.f; e.kc = w.kc; }
      return e;
    } catch { return null; }
  }
  // فك تغليفة عنصر واحد — يُستخدم في mkRead
  async function mkOpen(entry) {
    if (!entry || typeof entry !== "object") return null;
    if (entry.mkw && typeof entry.mkw === "object") {
      try {
        const devKp = await D.ensureDeviceKeypair();
        if (!devKp || !devKp.privateKey) return null;
        return await YijCrypto.unwrapFromDevice(
          { wrapped_key: entry.mkw.wk, iv: entry.mkw.iv, sender_public_key: entry.mkw.spk },
          devKp.privateKey
        );
      } catch { return null; }
    }
    return null;
  }
  // مفتاح توقيع الحساب — يُنشأ مرة ويخزن محليًا، وعلانيته تسجل لدى الخادم لا تتغير
  let _signingKey = null;
  async function ensureSigningKeypair() {
    if (_signingKey) return _signingKey;
    let rec = await prekeyStoreGet("sgkey");
    if (!rec) {
      rec = await YijCrypto.genEcdsaKeypair();
      await prekeyStorePut("sgkey", rec);
    }
    _signingKey = rec;
    return rec;
  }
  // رفع دفعة prekeys — يُستدعى مرة عند كل دخول: SPK فقط إن غاب الحساب بلا مفاتيح
  // إطلاقًا، وOPKs عند نقص الذخيرة دون 15. الخصوصيات تُلف لكل جهاز نشط للمالك (ADR-006)
  async function ensureSignedPreKeys() {
    try {
      if (!D.state.myKeys || !D.state.user) return;
      const sg = await ensureSigningKeypair();
      const st = await mod_api("/api/prekeys/bundle?self=1").catch(() => null);
      // CR-004 (W5.2): تدوير تلقائي لـSPK بعد 90 يومًا — كان الرفع مرة واحدة في
      // عمر الحساب. الخادم يقدّم spk_created_at ويقاعد السابقة تلقائيًا عند رفع
      // جديدة (retireOtherSpks) — الخصوصية القديمة تبقى محليًا لمصافحات X3DH الجارية
      const SPK_ROTATE_MS = 90 * 24 * 60 * 60 * 1000;
      const spkExpired = !!(st && typeof st.spk_created_at === "number" && st.spk_created_at > 0
        && (Date.now() - st.spk_created_at) >= SPK_ROTATE_MS);
      const needSpk = !st || !st.spk_kid || spkExpired;
      const needOpk = !st || (st.unused_opks || 0) < 15;
      if (!needSpk && !needOpk) return;
      const items = []; // {kind, kid, spki, priv, sig?}
      if (needSpk) {
        const kp = await YijCrypto.genKeypair();
        const kid = await YijCrypto.kidFor(kp.publicKey);
        const sig = await YijCrypto.signEcdsaRaw(sg.priv, YijCrypto.unb64(kp.publicKey));
        items.push({ kind: "spk", kid, spki: kp.publicKey, priv: kp.privateKey, sig });
      }
      const opkCount = needOpk ? 20 : 0;
      for (let i = 0; i < opkCount; i++) {
        const kp = await YijCrypto.genKeypair();
        const kid = await YijCrypto.kidFor(kp.publicKey);
        items.push({ kind: "opk", kid, spki: kp.publicKey, priv: kp.privateKey });
      }
      if (!items.length) return;
      // الخصوصيات تُلف لكل جهاز نشط (جهازي + غيرها) — أي جهاز للمالك يفتح أي خصوصية.
      // كاش الجلسة نفسه المستخدم في fanoutTargets — يقلل ضغط apiLimiter في e2e متعدد الأجهزة
      const wraps = [];
      let devices = [];
      if (D.state.ownDevKeys && D.state.ownDevKeys.length) {
        devices = D.state.ownDevKeys.map((d) => ({ id: d.id, device_public_key: d.pk }));
      } else {
        try {
          const r = await mod_api("/api/auth/devices");
          devices = (r.devices || []).filter((d) => d && !d.current && d.device_public_key);
          D.state.ownDevKeys = devices.map((d) => ({ id: d.id, pk: d.device_public_key, pqk: d.device_pq_key || null }));
        } catch { devices = []; }
      }
      for (const d of devices) {
        if (!d || !d.device_public_key) continue;
        for (const it of items) {
          try {
            const wrapped = await YijCrypto.wrapForDevice(D.state.myKeys.privateKey, D.state.myKeys.publicKey, d.device_public_key, JSON.stringify(it));
            wraps.push({ pid: it.kind + ":" + it.kid, device_id: d.id, payload: wrapped.wrapped_key, iv: wrapped.iv, sender_pk: D.state.myKeys.publicKey });
          } catch { /* جهاز فاشل لا يفسد البقية */ }
        }
      }
      // خزن الخصوصيات محليًا أولًا (الخزنة) — ثم ارفع
      for (const it of items) await prekeyStorePut(it.kind + ":" + it.kid, { priv: it.priv, spki: it.spki });
      await mod_api("/api/prekeys", { method: "POST", body: JSON.stringify({
        signing_pubkey: sg.pub,
        spk: items.find((it) => it.kind === "spk") || null,
        opks: items.filter((it) => it.kind === "opk").map((it) => ({ kid: it.kid, spki: it.spki })),
        wraps,
      }) });
    } catch (e) { console.warn("prekeys upload failed:", e && e.message); }
  }
  // P0 مراجعة 2026-12: العقد ثلاثي — الردّ `{exists:false}` وحده «لا bundle» موثق
  // من الخادم (عميل قديم بلا prekeys) ويعاد null بشكل مشروع. فشل النقل/المصادقة
  // يُرمى كما هو: تحويله إلى null كان يفتح خفض التشفير بحجب نقطة النهاية.
  async function fetchPeerBundle(pkB64) {
    const r = await mod_api("/api/prekeys/bundle?pk=" + encodeURIComponent(pkB64));
    if (r && r.exists === false) return null;
    return r;
  }
  // خصوصية مفتاح بالجهاز الحالي — إن غابت محليًا (الجهاز لا يملك الدفعة) يجلب الغلاف
  // الملفوف لجهازه من الخادم ويفتحه بمفتاح جهازه (ECDH جهاز-هوية)
  async function obtainPrekeyPriv(kind, kid) {
    const name = kind + ":" + kid;
    const local = await prekeyStoreGet(name);
    if (local && local.priv) return local;
    try {
      const w = await mod_api("/api/prekeys/priv-wrap?pid=" + encodeURIComponent(name));
      if (!w || !w.payload) return null;
      const devKp = await D.ensureDeviceKeypair();
      if (!devKp) return null;
      const pt = await YijCrypto.unwrapFromDevice(
        { wrapped_key: w.payload, iv: w.iv, sender_public_key: w.sender_pk }, devKp.privateKey
      );
      const rec = JSON.parse(pt);
      await prekeyStorePut(name, { priv: rec.priv, spki: rec.spki });
      return rec;
    } catch { return null; }
  }

  const mod = {
    init,
    prekeyStoreGet, prekeyStorePut, prekeyStoreDel,
    storeGet, storeSet,
    mkSeal, mkOpen,
    ensureSigningKeypair, ensureSignedPreKeys,
    fetchPeerBundle, obtainPrekeyPriv,
  };
  return mod;
});
