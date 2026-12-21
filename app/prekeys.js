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
  // CR-007 (W5.2 — الإغلاق الكامل): ذاكرة جلسة متطايرة لسجل المرسل mk عند قفل
  // الخزنة — الصدى الحي يعمل من RAM (عقد smoke.e2e.js:224: المرسل يرى رسالته
  // في الجلسة نفسها بلا أي إعادة تحميل)، وبلا كتابة أي مفتاح رسالة نصيًا إلى
  // localStorage على القرص إطلاقًا. بعد إغلاق التبويب تُمسح تلقائيًا، وبعد
  // تسجيل الخروج عبر clearSessionMk — كسب صريح للسرية الأمامية (FS).
  const _mkSessionCache = new Map();
  function clearSessionMk() { _mkSessionCache.clear(); }
  async function storeGet(name) {
    if (typeof YijVault !== "undefined" && YijVault.isUnlocked()) {
      try { const v = await YijVault.get(name); if (v != null) return v; } catch { /* */ }
    }
    // خزنة مقفلة: mk يعود من ذاكرة الجلسة أولًا ثم أي إرث نصي قديم للقراءة حصرًا
    if (/^yijeeb-dr-mk:/.test(name) && _mkSessionCache.has(name)) {
      return _mkSessionCache.get(name);
    }
    try { const raw = localStorage.getItem(name); return raw ? JSON.parse(raw) : null; } catch { return null; }
  }
  async function storeSet(name, val) {
    if (typeof YijVault !== "undefined" && YijVault.isUnlocked()) {
      try { await YijVault.put(name, val); return; } catch { /* */ }
    }
    // KWAEN-4 (CR-007/P1-4 — جزئي بعد دليل e2e): سجل الاستلام (rk) لا يُكتب نصًا
    // خارج الخزنة — خزنة مقفلة تعني فقدان إعادة فك تاريخ الاستلام فقط.
    // CR-007 (W5.2): mk يُحال لذاكرة الجلسة المتطايرة — لا كتابة نصية لا لـrk
    // ولا لـmk خارج الخزنة، والصدى الحي يعمل من RAM كما أثبت عقد smoke.e2e.js:224
    // (لا إعادة تحميل صفحة بين الإرسال وظهور الصدى).
    if (/^yijeeb-dr-rk:/.test(name)) {
      try { console.debug("[vault] rk log write skipped — vault locked:", name.slice(0, 18)); } catch { /* */ }
      return;
    }
    if (/^yijeeb-dr-mk:/.test(name)) {
      _mkSessionCache.set(name, Array.isArray(val) ? val.slice(-300) : val);
      try { console.debug("[vault] mk kept in session RAM only — vault locked:", name.slice(0, 18)); } catch { /* */ }
      return;
    }
    try { localStorage.setItem(name, JSON.stringify(val)); } catch { /* */ }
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
    clearSessionMk, // CR-007 (W5.2): تفريغ ذاكرة mk المتطايرة عند تسجيل الخروج
    ensureSigningKeypair, ensureSignedPreKeys,
    fetchPeerBundle, obtainPrekeyPriv,
  };
  return mod;
});
