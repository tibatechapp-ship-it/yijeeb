// ============================================================
// Yijeeb Double Ratchet (WS-3.4 / H-06) — مواصفات Signal
// ECDH P-256 + HKDF-SHA256 + HMAC-SHA256 + AES-256-GCM (WebCrypto فقط)
//
// الفكرة: كل متصفح يملك «خيط» (Thread) خاصًا لكل محادثة DM. مفتاح
// الخيط t = معرّف المتصفح (yijeeb_device). كل طرف يعالج خيط الآخر
// بصفة «المستجيب» (Signal RatchetInitBob) وخيطه الخاص بصفة
// «المُبادِئ» (RatchetInitAlice) — نفس الرياضيات تمامًا وبدون
// أي تنسيق مسبق: المفتاح العام للهوية يقوم مقام مفتاح الرتشة
// المنشور لدى المستجيب، وأول رسالة تُنشئ سلاسل الطرفين.
// الخادم ينقل الحمولة معتمًا فقط — الترويسة داخل حقل النص.
// ============================================================
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijRatchet = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, function () {
  const te = new TextEncoder();
  const b64 = (buf) => {
    const u = new Uint8Array(buf);
    let s = "";
    for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000));
    return btoa(s);
  };
  const unb64 = (s) => Uint8Array.from(atob(String(s)), (c) => c.charCodeAt(0));
  const raw2b64 = async (k) => b64(await crypto.subtle.exportKey("raw", k));
  const pkcs82b64 = async (k) => b64(await crypto.subtle.exportKey("pkcs8", k));

  const MAX_SKIP = 2000;          //Signal الافتراضي: مفاتيح متخطاة مسموحة لكل سلسلة
  const MAX_SKIPPED_TOTAL = 4000; //سقف المتجر الكلي — يحمي الذاكرة من الإغراق
  const MAX_THREADS_PER_CONV = 8; //خيوط متوازية (أجهزة الطرف الآخر) لكل محادثة
  const SKIPPED_TTL_MS = 72 * 3600 * 1000; // جولة 2026-12 (R1-ث4): Signal §8.4 — المفاتيح المتخطاة المحفوظة طويلًا خطر (استرجاع لاحق من مهاجم) فتُمحى بعد 72 ساعة
  const STATE_VERSION = 1;

  // ---- أساسيات ECDH ----
  async function genRatchetKeypair() {
    const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"]);
    return { pub: await raw2b64(kp.publicKey), priv: await pkcs82b64(kp.privateKey) };
  }
  const importPriv = (b) => crypto.subtle.importKey("pkcs8", unb64(b), { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const importPub = (b) => crypto.subtle.importKey("raw", unb64(b), { name: "ECDH", namedCurve: "P-256" }, false, []);

  async function dhBits(privB64, pubB64) {
    return crypto.subtle.deriveBits({ name: "ECDH", public: await importPub(pubB64) }, await importPriv(privB64), 256);
  }

  // ===== X3DH (ADR-006) — اشتقاق سر الجلسة من مفاتيح مسبقة موقعة =====
  // مواصفة X3DH (Signal §3): DH1 = DH(IK_A, SPK_B)، DH2 = DH(EK_A, IK_B)،
  // DH3 = DH(EK_A, SPK_B)، DH4 = DH(EK_A, OPK_B) اختيارية؛
  // SK = HKDF-SHA256(ikm = DH1||DH2||DH3[||DH4]، salt = 0^32، info = "yijeeb-x3dh-v1").
  // كل ناتج DH = 32 بايت raw ثابتًا (ECDH P-256) فالدمج مباشر بلا فواصل طولية.
  const X3DH_INFO = te.encode("yijeeb-x3dh-v1");
  async function x3dhHKDF(dhList) {
    const ikm = new Uint8Array(32 * dhList.length);
    for (let i = 0; i < dhList.length; i++) ikm.set(new Uint8Array(dhList[i]), i * 32);
    const base = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
    const out = await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: X3DH_INFO },
      base, 256
    );
    return b64(out);
  }
  // البادئ: يملك خصوصية الهوية + مفتاح عابر EK، وعلانية الطرف الآخر SPK/OPK الموقعة
  async function x3dhInitiator({ ikPriv, ikPeerPub, ekPriv, spkPeerPub, opkPeerPub = null }) {
    if (!ikPriv || !ikPeerPub || !ekPriv || !spkPeerPub) throw new Error("x3dh: missing initiator inputs");
    const dh1 = await dhBits(ikPriv, spkPeerPub);
    const dh2 = await dhBits(ekPriv, ikPeerPub);
    const dh3 = await dhBits(ekPriv, spkPeerPub);
    const dh4 = opkPeerPub ? await dhBits(ekPriv, opkPeerPub) : null;
    return dh4 ? x3dhHKDF([dh1, dh2, dh3, dh4]) : x3dhHKDF([dh1, dh2, dh3]);
  }
  // المستجيب: يعكس الأدوار — DH(SPK_B, IK_A)، DH(IK_B, EK_A)، DH(SPK_B, EK_A)، DH(OPK_B, EK_A)
  // يجب أن يعطي البتّات نفسها حتميًا (تناظر ECDH) ليعود SK متطابقًا.
  async function x3dhResponder({ spkPriv, ikPriv, ikPeerPub, ekPeerPub, opkPriv = null }) {
    if (!spkPriv || !ikPriv || !ikPeerPub || !ekPeerPub) throw new Error("x3dh: missing responder inputs");
    const dh1 = await dhBits(spkPriv, ikPeerPub);
    const dh2 = await dhBits(ikPriv, ekPeerPub);
    const dh3 = await dhBits(spkPriv, ekPeerPub);
    const dh4 = opkPriv ? await dhBits(opkPriv, ekPeerPub) : null;
    return dh4 ? x3dhHKDF([dh1, dh2, dh3, dh4]) : x3dhHKDF([dh1, dh2, dh3]);
  }

  // ---- اشتقاقات المواصفات ----
  // KDF_RK(rk, dh) → [rk', ck]
  async function kdfRK(rkB64, dhOut) {
    const base = await crypto.subtle.importKey("raw", dhOut, "HKDF", false, ["deriveBits"]);
    const out = new Uint8Array(await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: unb64(rkB64), info: te.encode("yijeeb-dr/rk-v1") },
      base, 512 // WebCrypto يقيس بالبت: 512 بت = 64 بايت
    ));
    return { rk: b64(out.slice(0, 32)), ck: b64(out.slice(32)) };
  }
  // KDF_CK(ck) → [ck', mk] — HMAC مفتاحه ck على ثابتَي 0x02/0x01
  async function hmac(keyB64, byte) {
    const key = await crypto.subtle.importKey("raw", unb64(keyB64), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return b64(await crypto.subtle.sign("HMAC", key, new Uint8Array([byte])));
  }
  async function kdfCK(ckB64) {
    return { ck: await hmac(ckB64, 0x02), mk: await hmac(ckB64, 0x01) };
  }
  // مفتاح الرسالة + IV من mk عبر HKDF (44 بايت: 32 مفتاح + 12 IV)
  async function deriveMessageKey(mkB64) {
    const base = await crypto.subtle.importKey("raw", unb64(mkB64), "HKDF", false, ["deriveBits"]);
    const out = new Uint8Array(await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: te.encode("yijeeb-dr/mk-v1") },
      base, 352 // 352 بت = 44 بايت: 32 مفتاح + 12 IV
    ));
    const key = await crypto.subtle.importKey("raw", out.slice(0, 32), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    return { key, iv: out.slice(32) };
  }

  function skippedCount(st) {
    let n = 0;
    for (const k of Object.keys(st.MKSKIPPED)) n += Object.keys(st.MKSKIPPED[k]).length;
    return n;
  }
  // جولة 2026-12 (R1-ث4): ختم زمني لكل مفتاح متخطى — خريطة MKTS موازية اختيارية
  // لـ MKSKIPPED (حقل جديد فلا كسر لحالات v1 المحفوظة القديمة بلا طوابع،
  // والبلا-طابع لا يُحكم عليه ويسقط للسقف العددي القائم حصرًا)
  function purgeExpiredSkipped(st, now = Date.now()) {
    if (!st.MKTS) return 0;
    let dropped = 0;
    for (const chain of Object.keys(st.MKTS)) {
      for (const n of Object.keys(st.MKTS[chain])) {
        if (now - st.MKTS[chain][n] > SKIPPED_TTL_MS) {
          delete st.MKTS[chain][n];
          if (st.MKSKIPPED[chain]) {
            delete st.MKSKIPPED[chain][n];
            if (!Object.keys(st.MKSKIPPED[chain]).length) delete st.MKSKIPPED[chain];
          }
          dropped++;
        }
      }
      if (!Object.keys(st.MKTS[chain]).length) delete st.MKTS[chain];
    }
    if (dropped) st.used = now;
    return dropped;
  }

  function purgeOldestSkipped(st) {
    // إزالة أقدم مفتاح متخطى عند تجاوز السقف الكلي — «الأقدم» بالطابع الزمني
    // إن توفر (R1-ث8: كان الترتيب معجميًا على معرف السلسلة وهو تقريب غير دقيق)
    while (skippedCount(st) >= MAX_SKIPPED_TOTAL) {
      let bestChain = null, bestN = null, bestKey = Infinity;
      for (const chain of Object.keys(st.MKSKIPPED)) {
        for (const n of Object.keys(st.MKSKIPPED[chain])) {
          const ts = (st.MKTS && st.MKTS[chain] && st.MKTS[chain][n] != null) ? st.MKTS[chain][n] : Number.MAX_SAFE_INTEGER - 1;
          if (ts < bestKey) { bestKey = ts; bestChain = chain; bestN = n; }
        }
      }
      if (bestChain === null) break;
      delete st.MKSKIPPED[bestChain][bestN];
      if (st.MKTS && st.MKTS[bestChain]) delete st.MKTS[bestChain][bestN];
      if (!Object.keys(st.MKSKIPPED[bestChain]).length) delete st.MKSKIPPED[bestChain];
      if (st.MKTS && st.MKTS[bestChain] && !Object.keys(st.MKTS[bestChain]).length) delete st.MKTS[bestChain];
    }
  }

  async function skipMessageKeys(st, until) {
    if (st.CKr == null) return;
    if (until == null || until <= st.Nr) return;
    if (st.Nr + MAX_SKIP < until) throw new Error("too many skipped messages");
    while (st.Nr < until) {
      const { ck, mk } = await kdfCK(st.CKr);
      st.CKr = ck;
      if (!st.MKSKIPPED[st.DHr]) st.MKSKIPPED[st.DHr] = {};
      st.MKSKIPPED[st.DHr][st.Nr] = mk;
      if (!st.MKTS) st.MKTS = {};
      if (!st.MKTS[st.DHr]) st.MKTS[st.DHr] = {};
      st.MKTS[st.DHr][st.Nr] = Date.now();
      st.Nr += 1;
    }
    purgeExpiredSkipped(st);
    purgeOldestSkipped(st);
  }

  async function dhRatchet(st, header) {
    st.PN = st.Ns;
    st.Ns = 0; st.Nr = 0;
    st.DHr = header.dh;
    let out = await kdfRK(st.RK, await dhBits(st.DHs.priv, st.DHr));
    st.RK = out.rk; st.CKr = out.ck;
    st.DHs = await genRatchetKeypair();
    out = await kdfRK(st.RK, await dhBits(st.DHs.priv, st.DHr));
    st.RK = out.rk; st.CKs = out.ck;
  }

  // ---- تهيئة الخيط ----
  // المُبادِئ (خيط جهازي): DHs مفتاح رتشة جديد، DHr = مفتاح هوية الطرف الآخر
  async function initInitiator(sharedBitsB64, peerIdentityPubB64) {
    const DHs = await genRatchetKeypair();
    const out = await kdfRK(sharedBitsB64, await dhBits(DHs.priv, peerIdentityPubB64));
    return {
      v: STATE_VERSION, RK: out.rk, DHs, DHr: peerIdentityPubB64,
      CKs: out.ck, CKr: null, Ns: 0, Nr: 0, PN: 0, MKSKIPPED: {}, used: Date.now(),
    };
  }
  // المستجيب (خيط جهاز الطرف الآخر): خامد حتى أول رسالة تُنشئ السلاسل
  async function initResponder(sharedBitsB64, myIdentityKeypair) {
    return {
      v: STATE_VERSION, RK: sharedBitsB64, DHs: { pub: myIdentityKeypair.publicKey, priv: myIdentityKeypair.privateKey },
      DHr: null, CKs: null, CKr: null, Ns: 0, Nr: 0, PN: 0, MKSKIPPED: {}, used: Date.now(),
    };
  }

  // ---- تشفير/فك ----
  // يعيد الشكل السلكي: { t, rh: {dh, pn, n}, ct, iv }
  async function ratchetEncrypt(st, threadId, plaintext, aad) {
    if (!st || !st.CKs) throw new Error("no sending chain");
    const { ck, mk } = await kdfCK(st.CKs);
    st.CKs = ck;
    const rh = { dh: st.DHs.pub, pn: st.PN, n: st.Ns };
    st.Ns += 1;
    st.used = Date.now();
    const { key, iv } = await deriveMessageKey(mk);
    const additionalData = te.encode(String(aad) + "|" + JSON.stringify(rh));
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData }, key, te.encode(plaintext)
    );
    return {
      t: threadId, rh,
      ct: b64(ct),
      iv: b64(iv),
      mk, // للمرسل فقط: يُحفظ محليًا لفك صدى رسالته/تاريخه — لا يُرسل عبر الشبكة إطلاقًا
    };
  }

  // فك رسالة بمفتاح رسالة محفوظ محليًا (سجل مرسل) — مع تحقق AAD كامل كما في الفك الطبيعي
  async function decryptWithStoredMk(mkB64, ctB64, ivB64, aadStr, rh) {
    if (!mkB64 || !rh) throw new Error("bad stored mk call");
    const aadBytes = te.encode(String(aadStr) + "|" + JSON.stringify(rh));
    return decryptWithMk(mkB64, ctB64, ivB64, aadBytes);
  }

  async function decryptWithMk(mk, ctB64, ivB64, aadBytes) {
    const { key, iv } = await deriveMessageKey(mk);
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: ivB64 ? unb64(ivB64) : iv, additionalData: aadBytes },
      key, unb64(ctB64)
    );
    return new TextDecoder().decode(pt);
  }

  async function trySkipped(st, rh, ctB64, ivB64, aadStr, out) {
    const store = st.MKSKIPPED[rh.dh];
    if (!store) return null;
    const mk = store[rh.n];
    if (mk === undefined) return null;
    const aad = te.encode(String(aadStr) + "|" + JSON.stringify(rh));
    const pt = await decryptWithMk(mk, ctB64, ivB64, aad);
    delete store[rh.n];
    if (st.MKTS && st.MKTS[rh.dh]) {
      delete st.MKTS[rh.dh][rh.n];
      if (!Object.keys(st.MKTS[rh.dh]).length) delete st.MKTS[rh.dh];
    }
    if (!Object.keys(store).length) delete st.MKSKIPPED[rh.dh];
    st.used = Date.now();
    if (out) out.mk = mk;
    return pt;
  }

  // يعيد النص الصريح أو يرمي خطأ. يعدّل الحالة فقط عند نجاح الفك.
  // الترتيب حسب المواصفات: المخزون المتخطى ← خطوة DH إن تغيّر المفتاح ← تخطي n ← فك.
  // المستجيب الخامد (CKr=null, DHr=null) يمر بخطوة DH هنا فتنشأ سلسلة استلامه.
  // المعامل out (اختياري) يُملأ بـ mk عند النجاح — لسجل الاستلام المحلي في التطبيق.
  async function ratchetDecrypt(st, threadId, rh, ctB64, ivB64, aadStr, out) {
    // تدقيق التقرير الخارجي (P2): كان الفحص يقبل أعداد سلاسل سالبة وقيم dh بأي شكل
    // — نرفض السالب، ونضع سقفاً معقولاً، ونتحقق من شكل المفتاح العام (P-256 خام:
    // 65 بايت تبدأ بـ0x04) قبل أي عملية ECDH.
    if (!rh || typeof rh.dh !== "string" || !Number.isInteger(rh.n) || !Number.isInteger(rh.pn) ||
        rh.n < 0 || rh.pn < 0 || rh.n > 4294967295 || rh.pn > 4294967295)
      throw new Error("bad ratchet header");
    let dhRaw = null;
    try { dhRaw = Uint8Array.from(atob(rh.dh), (c) => c.charCodeAt(0)); } catch { dhRaw = null; }
    if (!dhRaw || dhRaw.length !== 65 || dhRaw[0] !== 0x04) throw new Error("bad ratchet header");
    const aad = String(aadStr);
    // P0 (مراجعة 2026-12-20): العمل على نسخة معزولة — skipMessageKeys وdhRatchet كانا
    // يعدلان st قبل التحقق من وسم الفك رغم تعهد التعليق، فرسالة مزوّرة واحدة تدمّر
    // جلسة أي مستدعٍ يمرر مرجعًا حيًا. الحالة كلها سلاسل b64 وأرقام فالنسخ آمنة،
    // والالتصاق بنسخة الأصل فقط بعد نجاح الفك (commit-on-success فعليًا).
    const work = (typeof structuredClone === "function")
      ? structuredClone(st)
      : JSON.parse(JSON.stringify(st));
    const skipped = await trySkipped(work, rh, ctB64, ivB64, aad, out);
    if (skipped !== null) {
      Object.assign(st, work);
      return skipped;
    }
    if (rh.dh !== work.DHr) {
      await skipMessageKeys(work, rh.pn);
      await dhRatchet(work, rh);
    }
    await skipMessageKeys(work, rh.n);
    const { ck, mk } = await kdfCK(work.CKr);
    const aadBytes = te.encode(aad + "|" + JSON.stringify(rh));
    const pt = await decryptWithMk(mk, ctB64, ivB64, aadBytes);
    work.CKr = ck;
    work.Nr += 1;
    work.used = Date.now();
    Object.assign(st, work);
    if (out) out.mk = mk;
    return pt;
  }

  // ---- تخزين الحالة (ADR-007): مهايئ قابل للحقن — الخزنة المشفرة افتراضيًا في
  // التطبيق، وlocalStorage وقاحًا للتوافق والاختبارات. الفشل يُسجّل ويُبَثّ حدثًا.
  // العقد القديم localStorage حصرًا استُبدل بموافقة ADR-007: بنود الرتشة تُكتب في
  // الخزنة مباشرة (بلا إعادة إصدار نصي عند الإقلاع) مع ترحيل لمرة واحدة من النصي.
  const keyOf = (convId, threadId) => `yijeeb-dr:${convId}:${threadId}`;
  let stAd = null;
  function setStorageAdapter(a) { stAd = a || null; }
  function notifyStorageError(op, err) {
    try { console.error("[ratchet] فشل " + op + " حالة الرتشة:", (err && err.message) || err); } catch { /* */ }
    try {
      if (typeof self !== "undefined" && self.dispatchEvent) {
        self.dispatchEvent(new CustomEvent("yijeeb:ratchet-storage-error", { detail: { op, message: String((err && err.message) || err) } }));
      }
    } catch { /* */ }
  }
  function normalizeLoaded(st) {
    if (!st || st.v !== STATE_VERSION) return null;
    purgeExpiredSkipped(st); // جولة 2026-12: كنس المفاتيح المتخطاة المنتهية عند كل تحميل
    return st;
  }
  async function saveState(convId, threadId, st) {
    // تدقيق التقرير الخارجي (P1): كان الفشل يُبلغ حدثاً فقط ثم تُبتلع — لا يستطيع
    // المستدعي الاعتماد على نجاح الحفظ، فتُرسل رسالة بحالة لم تُدّخر (إعادة استخدام
    // مفتاح بعد إعادة التحميل). العقد الجديد: الفشل مرئي (حدث + console) ويُرمي
    // للمستدعي — مسار الإرسال يجب أن يمنع الإرسال، ومسار الاستلام يلتقطه صراحةً.
    try {
      if (stAd) await stAd.set(keyOf(convId, threadId), st);
      else localStorage.setItem(keyOf(convId, threadId), JSON.stringify(st));
    }
    catch (e) {
      notifyStorageError("حفظ", e);
      e && typeof e === "object" && (e.code = "YJ_RATCHET_PERSIST_FAILED");
      throw e;
    } // TYB-9 + تدقيق التقرير: لا ابتلاع صامت — الفشل مرئي وواصل للمستدعي
  }
  async function loadState(convId, threadId) {
    try {
      if (stAd) {
        const v = await stAd.get(keyOf(convId, threadId));
        if (v) return normalizeLoaded(v);
      }
      const raw = localStorage.getItem(keyOf(convId, threadId));
      if (!raw) return null;
      return normalizeLoaded(JSON.parse(raw));
    } catch { return null; }
  }
  async function dropState(convId, threadId) {
    try { if (stAd) await stAd.del(keyOf(convId, threadId)); } catch { /* */ }
    try { localStorage.removeItem(keyOf(convId, threadId)); } catch { /* */ }
  }
  async function listThreads(convId) {
    const pre = `yijeeb-dr:${convId}:`;
    try {
      if (stAd) return (await stAd.keys(pre)).map((k) => k.slice(pre.length));
      const out = [];
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k && k.startsWith(pre)) out.push(k.slice(pre.length));
      }
      return out;
    } catch { return []; }
  }
  // تنظيف الخيوط القديمة فوق السقف (إبقاء خيطي المحلي + الأحدث استخدامًا)
  async function trimThreads(convId, keepThreadIds) {
    const entries = [];
    for (const tid of await listThreads(convId)) {
      const st = await loadState(convId, tid);
      if (st) entries.push({ tid, st });
    }
    entries.sort((a, b) => (b.st.used || 0) - (a.st.used || 0));
    let kept = 0;
    for (const e of entries) {
      if (keepThreadIds.includes(e.tid) || kept < MAX_THREADS_PER_CONV) { kept++; continue; }
      await dropState(convId, e.tid);
    }
  }

  function canSend(st) { return !!(st && st.CKs); }

  return {
    initInitiator, initResponder, ratchetEncrypt, ratchetDecrypt, decryptWithStoredMk,
    saveState, loadState, dropState, listThreads, trimThreads,
    canSend, setStorageAdapter, x3dhInitiator, x3dhResponder,
    MAX_SKIP, MAX_SKIPPED_TOTAL, MAX_THREADS_PER_CONV, SKIPPED_TTL_MS, _purgeExpiredSkipped: purgeExpiredSkipped,
    // أدوات داخلية للاختبارات
    _kdfRK: kdfRK, _kdfCK: kdfCK, _dhBits: dhBits, _genRatchetKeypair: genRatchetKeypair, _x3dhHKDF: x3dhHKDF,
  };
});
