"use strict";
/* ============================================================
   F5-ت13: الخزنة المشفرة المحلية (نمط wa_logger المتصاعد + نمط قفل الهوية القائم)
   - العبارة → PBKDF2-SHA256 (600k) → مفتاح غلاف؛ مفتاح الخزنة الرئيسي (32B عشوائي)
     يُغلَّف به ويُخزَّن — تدوير العبارة = إعادة تغليف بلا لمس البنود.
   - البنود: AES-256-GCM مع AAD = اسم البند (لا تبديل أسماء ممكن تشفيريًا).
   - فشل فتح الخزنة: تأخير تصاعدي 30ث→60ث→5د→15د→ساعة، يُحفَظ فيصمد إعادة التحميل.
   - التخزين عبر مُهايئ قابل للحقن: IndexedDB في المتصفح، Map في الاختبارات.
   - المفتاح الرئيسي في الذاكرة فقط: lock() يمحوه، ولا يُكتب على القرص أبدًا.
   ============================================================ */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.YijVault = factory();
})(typeof self !== "undefined" ? self : this, function () {
  const PBKDF2_ITER = 600000;
  const BACKOFF_MS = [30000, 60000, 300000, 900000, 3600000];
  const META_KEY = "vault:meta";
  const ITEM_PREFIX = "item:";
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  // —— b64 آمن الحجم (بلا استدعاء spread على مخازن كبيرة)
  const b64 = (buf) => (typeof Buffer !== "undefined"
    ? Buffer.from(buf).toString("base64")
    : (function (u) { let s = ""; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); })(new Uint8Array(buf)));
  const unb64 = (s) => (typeof Buffer !== "undefined"
    ? new Uint8Array(Buffer.from(String(s), "base64"))
    : Uint8Array.from(atob(String(s)), (c) => c.charCodeAt(0)));

  // —— مُهايئ التخزين (اختبار/استبدال) ومُهايئ IndexedDB للمتصفح
  function memoryAdapter() {
    const m = new Map();
    return {
      async get(k) { return m.has(k) ? m.get(k) : null; },
      async put(k, v) { m.set(k, v); },
      async del(k) { m.delete(k); },
      async keys(prefix) { return [...m.keys()].filter((k) => k.startsWith(prefix || "")); },
    };
  }
  function idbAdapter(dbName) {
    let dbp = null;
    function open() {
      if (dbp) return dbp;
      dbp = new Promise((res, rej) => {
        const req = indexedDB.open(dbName || "yijeeb-vault", 1);
        req.onupgradeneeded = () => req.result.createObjectStore("kv");
        req.onsuccess = () => res(req.result);
        req.onerror = () => rej(req.error);
      });
      return dbp;
    }
    async function tx(mode, fn) {
      const db = await open();
      return new Promise((res, rej) => {
        const t = db.transaction("kv", mode);
        const st = t.objectStore("kv");
        const out = fn(st);
        t.oncomplete = () => res(out && typeof out.result !== "undefined" ? out.result : out);
        t.onerror = () => rej(t.error);
      });
    }
    return {
      async get(k) { return tx("readonly", (st) => st.get(k)); },
      async put(k, v) { return tx("readwrite", (st) => { st.put(v, k); }); },
      async del(k) { return tx("readwrite", (st) => { st.delete(k); }); },
      async keys(prefix) {
        const db = await open();
        return new Promise((res, rej) => {
          const t = db.transaction("kv", "readonly");
          const req = t.objectStore("kv").getAllKeys();
          req.onsuccess = () => res(req.result.filter((k) => k.startsWith(prefix || "")));
          req.onerror = () => rej(req.error);
        });
      },
    };
  }
  let storage = memoryAdapter();
  function setStorage(adapter) { storage = adapter; }
  function useIdb(dbName) { storage = idbAdapter(dbName); }

  // —— درس المراجعة 2026-12-16: الخزنة افتراضيًا — مفتاح جهاز غير قابل للاستخراج
  // (extractable:false — مادته في مخزن المتصفح لا على القرص) يغلّف المفتاح الرئيسي:
  // حالة الرتشة لا تبقى صريحة في التخزين وبلا عبارة مطالِبة وبلا خطر إقفال.
  // مقبض المفتاح (CryptoKey قابل للاستنساخ البنيوي) في IndexedDB مستقل — القراءة
  // منه تعيد مقبضًا صالحًا للاستعمال حصرًا، والاستخراج محظور على مستوى المحرك.
  const DEV_DB = "yijeeb-vault-dev";
  let devStore = null;
  function defaultDevStore() {
    if (typeof indexedDB === "undefined") {
      const m = new Map();
      return { async get() { return m.get("dk") || null; }, async put(k) { m.set("dk", k); }, async clear() { m.clear(); } };
    }
    let dbp = null;
    function open() {
      if (dbp) return dbp;
      dbp = new Promise((res, rej) => {
        const req = indexedDB.open(DEV_DB, 1);
        req.onupgradeneeded = () => req.result.createObjectStore("kv");
        req.onsuccess = () => res(req.result);
        req.onerror = () => rej(req.error);
      });
      return dbp;
    }
    async function tx(mode, fn) {
      const db = await open();
      return new Promise((res, rej) => {
        const t = db.transaction("kv", mode);
        const st = t.objectStore("kv");
        const out = fn(st);
        t.oncomplete = () => res(out && typeof out.result !== "undefined" ? out.result : out);
        t.onerror = () => rej(t.error);
      });
    }
    return {
      async get() { return tx("readonly", (st) => st.get("dk")); },
      async put(k) { return tx("readwrite", (st) => { st.put(k, "dk"); }); },
      async clear() { return tx("readwrite", (st) => { st.delete("dk"); }); },
    };
  }
  function setDeviceKeyStore(adapter) { devStore = adapter; }
  function ensureDevStore() { if (!devStore) devStore = defaultDevStore(); return devStore; }

  // —— ساعة قابلة للحقن (اختبارات التأخير التصاعدي)
  let nowFn = () => Date.now();
  function setClock(fn) { nowFn = fn; }

  let masterKey = null; // CryptoKey — الذاكرة فقط

  async function deriveWrapKey(pass, salt) {
    const base = await crypto.subtle.importKey("raw", enc.encode(String(pass)), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations: PBKDF2_ITER, hash: "SHA-256" },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  // تفعيل الخزنة بعبارة (أول مرة) — تُنشئ مفتاحًا رئيسيًا وتغلّفه
  async function enable(pass) {
    // KWAEN-4 W4 (YJ4-021): الحد الأدنى للعبارة 10 محارف — كان 4 يسمح بعبارات
    // تُكسر بالتخمين القاموسي داخل ساعات على جهاز عادي؛ الرفض عند الإلزام لا عند
    // محاولة الفتح (عبارة خاطئة قصيرة تبقى «عبارة خاطئة» لا «ضعيفة»)
    if (typeof pass !== "string" || pass.length < 10) throw new Error("weak passphrase (min 10)");
    const meta = await storage.get(META_KEY);
    // تحصين H1: الخزنة المفعّلة لا تُفعَّل ثانيًا أبدًا حتى وهي مقفلة —
    // كان الشرط القديم (meta && masterKey) يسمح بتفعيل ثانٍ فوق خزنة مقفلة
    // فيستبدل المفتاح الرئيسي ويُتلف كل البنود المشفرة به صامتًا (بلا استرداد)
    if (meta) return false;
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const wrapKey = await deriveWrapKey(pass, salt);
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const wrapped = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: enc.encode("vault:master") },
      wrapKey, raw
    );
    await storage.put(META_KEY, {
      v: 1, it: PBKDF2_ITER, salt: b64(salt), iv: b64(iv), wrapped: b64(wrapped),
      failures: 0, nextAllowedAt: 0, createdAt: nowFn(),
    });
    masterKey = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    return true;
  }

  async function isConfigured() { return !!(await storage.get(META_KEY)); }
  // نمط الخزنة: "device" (افتراضي — مفتاح جهاز) أو "passphrase" (عبارة صريحة)
  async function mode() {
    const meta = await storage.get(META_KEY);
    return meta ? (meta.mode || "passphrase") : null;
  }

  // فتح بالعبارة — مع تأخير تصاعدي محفوظ عند الفشل
  async function unlock(pass) {
    const meta = await storage.get(META_KEY);
    if (!meta) throw new Error("not configured");
    // نمط الجهاز لا يُفتح بعبارة — الفتح الصامت عبر unlockDevice حصرًا
    if (meta.mode === "device") throw new Error("device mode");
    if (masterKey) return true;
    const until = meta.nextAllowedAt || 0;
    if (nowFn() < until) {
      const e = new Error("locked out");
      e.until = until;
      throw e;
    }
    let raw;
    try {
      const wrapKey = await deriveWrapKey(pass, unb64(meta.salt));
      raw = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: unb64(meta.iv), additionalData: enc.encode("vault:master") },
        wrapKey, unb64(meta.wrapped)
      );
    } catch {
      const failures = (meta.failures || 0) + 1;
      const next = nowFn() + BACKOFF_MS[Math.min(failures - 1, BACKOFF_MS.length - 1)];
      await storage.put(META_KEY, { ...meta, failures, nextAllowedAt: next });
      const e = new Error("bad passphrase");
      e.failures = failures;
      e.until = next;
      throw e;
    }
    masterKey = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    await storage.put(META_KEY, { ...meta, failures: 0, nextAllowedAt: 0, lastOpenedAt: nowFn() });
    return true;
  }

  function lock() { masterKey = null; }
  function isUnlocked() { return !!masterKey; }
  async function blockedUntil() {
    const meta = await storage.get(META_KEY);
    return (meta && meta.nextAllowedAt) || 0;
  }

  // —— التفعيل الافتراضي بمفتاح الجهاز (بلا عبارة) + الفتح الصامت + الترقية لعبارة
  async function enableDevice() {
    const meta = await storage.get(META_KEY);
    if (meta) return false; // نفس حارس H1 — لا تفعيل ثانٍ أبدًا
    const devKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const wrapped = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, devKey, raw);
    await ensureDevStore().put(devKey);
    await storage.put(META_KEY, {
      v: 1, mode: "device", iv: b64(iv), wrapped: b64(wrapped),
      failures: 0, nextAllowedAt: 0, createdAt: nowFn(),
    });
    masterKey = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    return true;
  }

  // فتح صامت بمفتاح الجهاز — نفس التأخير التصاعدي المحفوظ عند الفشل
  async function unlockDevice() {
    const meta = await storage.get(META_KEY);
    if (!meta || meta.mode !== "device") throw new Error("not device mode");
    if (masterKey) return true;
    const until = meta.nextAllowedAt || 0;
    if (nowFn() < until) {
      const e = new Error("locked out");
      e.until = until;
      throw e;
    }
    let raw;
    try {
      const devKey = await ensureDevStore().get();
      if (!devKey) throw new Error("no device key");
      raw = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(meta.iv) }, devKey, unb64(meta.wrapped));
    } catch {
      const failures = (meta.failures || 0) + 1;
      const next = nowFn() + BACKOFF_MS[Math.min(failures - 1, BACKOFF_MS.length - 1)];
      await storage.put(META_KEY, { ...meta, failures, nextAllowedAt: next });
      const e = new Error("device unlock failed");
      e.failures = failures;
      e.until = next;
      throw e;
    }
    masterKey = await crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    await storage.put(META_KEY, { ...meta, failures: 0, nextAllowedAt: 0, lastOpenedAt: nowFn() });
    return true;
  }

  // ترقية الخزنة الافتراضية إلى عبارة صريحة — الخام يُسترجع بفك المغلَّف بمفتاح
  // الجهاز (المفتاح نفسه غير قابل للاستخراج؛ المغلَّف قابل للفك بالمقبض الصالح)
  async function upgradeToPassphrase(pass) {
    if (!masterKey) throw new Error("vault locked");
    // KWAEN-4 W4 (YJ4-021): نفس الحد الأدنى 10 — الترقية تعين عبارة جديدة كاملة
    if (typeof pass !== "string" || pass.length < 10) throw new Error("weak passphrase (min 10)");
    const meta = await storage.get(META_KEY);
    if (!meta) throw new Error("not configured");
    if (meta.mode !== "device") throw new Error("not device mode");
    const devKey = await ensureDevStore().get();
    if (!devKey) throw new Error("no device key");
    const raw = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(meta.iv) }, devKey, unb64(meta.wrapped));
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const wrapKey = await deriveWrapKey(pass, salt);
    const iv2 = crypto.getRandomValues(new Uint8Array(12));
    const wrapped2 = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv2, additionalData: enc.encode("vault:master") },
      wrapKey, raw
    );
    await storage.put(META_KEY, {
      v: 1, it: PBKDF2_ITER, mode: "passphrase", salt: b64(salt), iv: b64(iv2), wrapped: b64(wrapped2),
      failures: 0, nextAllowedAt: 0, createdAt: meta.createdAt, upgradedAt: nowFn(),
    });
    await ensureDevStore().clear(); // تقليل الاحتفاظ — مقبض الجهاز لم يعد لاحقًا
    return true;
  }

  async function put(name, obj) {
    if (!masterKey) throw new Error("vault locked");
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: enc.encode(ITEM_PREFIX + name) },
      masterKey, enc.encode(JSON.stringify(obj))
    );
    await storage.put(ITEM_PREFIX + name, { iv: b64(iv), ct: b64(ct) });
    return true;
  }

  async function get(name) {
    if (!masterKey) throw new Error("vault locked");
    const rec = await storage.get(ITEM_PREFIX + name);
    if (!rec) return null;
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: unb64(rec.iv), additionalData: enc.encode(ITEM_PREFIX + name) },
      masterKey, unb64(rec.ct)
    );
    return JSON.parse(dec.decode(pt));
  }

  async function remove(name) { await storage.del(ITEM_PREFIX + name); return true; }

  // أسماء البنود المخزنة (بالبادئة) — للترحيل/الاستعادة من app.js
  async function listItems() {
    const ks = await storage.keys(ITEM_PREFIX);
    return ks.map((k) => k.slice(ITEM_PREFIX.length));
  }

  // مسح كامل (سلوك المسح المقصود — لا استرداد)
  async function destroy() {
    for (const k of await storage.keys("")) await storage.del(k);
    masterKey = null;
    return true;
  }

  return {
    enable, unlock, lock, isUnlocked, isConfigured, blockedUntil,
    enableDevice, unlockDevice, upgradeToPassphrase, mode,
    put, get, remove, listItems, destroy,
    setStorage, useIdb, setClock, setDeviceKeyStore,
    memoryAdapter,
    PBKDF2_ITER, BACKOFF_MS, META_KEY, ITEM_PREFIX,
  };
});
