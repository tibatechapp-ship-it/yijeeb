"use strict";
/* ============================================================
   F6-ت17: قفل التطبيق بثلاثة رموز (نمط Kryfo المؤكد نصًا)
   - رمز حقيقي → يفتح الحساب الكامل (المسار العادي للإقلاع).
   - رمز مخادع → ملف نظيف منفصل التخزين: الجلسة تعمل على قاعدة
     IndexedDB مستقلة (yijeeb-decoy) ولا تقرأ أي بيانات الحساب الحقيقي.
   - رمز مسح → يمحو كل البيانات المحلية فورًا: كل قواعد yijeeb* +
     مفاتيح yijeeb* في localStorage + الكاش — لا استرداد (سلوك مقصود موثق).
   - التخزين: بصمات PBKDF2-SHA256 مملحة لكل وضع، وفصل النطاقات عبر
     دمج اسم الوضع في الملح — الرمز نفسه في وضعين = بصمتان مختلفتان.
     الأوضاع المفعلة كلها تُفحص على التوازي (زمن فتح ثابت عمليًا
     لا يكشف أي وضع)، ورسالة الخطأ واحدة لا تميّز بين الرموز.
   - تأخير تصاعدي محفوظ عند الفشل 30ث→60ث→5د→15د→ساعة (نمط الخزنة ت13).
   - لا شيء يصل الخادم أبدًا — الخادم لا يعلم بوجود القفل أو أوضاعه أصلاً.
   - التخزين عبر مُهايئ قابل للحقن: IndexedDB في المتصفح، Map في الاختبارات.
   ============================================================ */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.YijAppLock = factory();
})(typeof self !== "undefined" ? self : this, function () {
  const PBKDF2_ITER = 300000;
  const BACKOFF_MS = [30000, 60000, 300000, 900000, 3600000];
  const REC_KEY = "applock:v1";
  const MIN_LEN = 4;
  const MODES = ["real", "decoy", "wipe"];
  const DB_NAME = "yijeeb-applock";
  const DECOY_DB = "yijeeb-decoy"; // قاعدة الجلسة المخادعة المستقلة (يبدّلها app.js)
  const WIPE_DBS = ["yijeeb", "yijeeb-vault", "yijeeb-applock", "yijeeb-decoy"];
  const enc = new TextEncoder();

  const b64 = (buf) => (typeof Buffer !== "undefined"
    ? Buffer.from(buf).toString("base64")
    : (function (u) { let s = ""; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); })(new Uint8Array(buf)));
  const unb64 = (s) => (typeof Buffer !== "undefined"
    ? new Uint8Array(Buffer.from(String(s), "base64"))
    : Uint8Array.from(atob(String(s)), (c) => c.charCodeAt(0)));

  // —— مُهايئ التخزين (اختبار/استبدال) ومُهايئ IndexedDB للمتصفح — نمط الخزنة ت13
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
        const req = indexedDB.open(dbName || DB_NAME, 1);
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
  function useIdb() { storage = idbAdapter(DB_NAME); }

  // —— ساعة قابلة للحقن (اختبارات التأخير التصاعدي)
  let nowFn = () => Date.now();
  function setClock(fn) { nowFn = fn; }

  // بصمة وضع: PBKDF2 بملح = عشوائي 16B + اسم الوضع — فصل نطاقات الأوضاع
  async function modeHash(pin, mode, saltBytes) {
    const salt = new Uint8Array(saltBytes.length + mode.length);
    salt.set(saltBytes, 0);
    salt.set(enc.encode(mode), saltBytes.length);
    const base = await crypto.subtle.importKey("raw", enc.encode(String(pin)), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations: PBKDF2_ITER, hash: "SHA-256" }, base, 256
    );
    return b64(bits);
  }

  // مقارنة زمن-ثابت للبصمات
  function constEq(a, b) {
    if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return d === 0;
  }

  async function makeMode(pin, mode) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    return { salt: b64(salt), hash: await modeHash(pin, mode, salt) };
  }

  // تفعيل القفل: الرمز الحقيقي إلزامي، والمخادع/المسح اختياريان
  async function enable({ real, decoy, wipe } = {}) {
    if (typeof real !== "string" || real.length < MIN_LEN) throw new Error("weak real pin");
    const existing = await storage.get(REC_KEY);
    if (existing) return false; // مفعّل بالفعل — يُزال أولًا بالرمز الحقيقي
    const modes = { real: await makeMode(real, "real") };
    if (typeof decoy === "string" && decoy.length >= MIN_LEN) modes.decoy = await makeMode(decoy, "decoy");
    if (typeof wipe === "string" && wipe.length >= MIN_LEN) modes.wipe = await makeMode(wipe, "wipe");
    await storage.put(REC_KEY, { v: 1, it: PBKDF2_ITER, modes, failures: 0, nextAllowedAt: 0, createdAt: nowFn() });
    return true;
  }

  async function status() {
    const rec = await storage.get(REC_KEY);
    if (!rec) return { configured: false };
    return {
      configured: true,
      hasDecoy: !!rec.modes.decoy,
      hasWipe: !!rec.modes.wipe,
      failures: rec.failures || 0,
      nextAllowedAt: rec.nextAllowedAt || 0,
    };
  }

  // فتح: يفحص كل الأوضاع المفعلة على التوازي ويعيد الوضع أو null — بلا تمييز في الرسالة
  async function unlock(pin) {
    const rec = await storage.get(REC_KEY);
    if (!rec) throw new Error("not configured");
    if (typeof pin !== "string" || !pin) return null;
    if (nowFn() < (rec.nextAllowedAt || 0)) {
      const e = new Error("locked out");
      e.until = rec.nextAllowedAt;
      throw e;
    }
    const names = MODES.filter((m) => rec.modes[m]);
    const hashes = await Promise.all(names.map((m) => modeHash(pin, m, unb64(rec.modes[m].salt))));
    let hit = null;
    for (let i = 0; i < names.length; i++) if (constEq(hashes[i], rec.modes[names[i]].hash)) hit = names[i];
    if (hit) {
      await storage.put(REC_KEY, { ...rec, failures: 0, nextAllowedAt: 0, lastOpenedAt: nowFn() });
      return hit;
    }
    const failures = (rec.failures || 0) + 1;
    const next = nowFn() + BACKOFF_MS[Math.min(failures - 1, BACKOFF_MS.length - 1)];
    await storage.put(REC_KEY, { ...rec, failures, nextAllowedAt: next });
    return null;
  }

  // الإزالة تتطلب الرمز الحقيقي فقط — الأوضاع الأخرى لا تُلغي القفل، والفشل يحسب في التأخير
  async function disable(pin) {
    const rec = await storage.get(REC_KEY);
    if (!rec) return false;
    if (nowFn() < (rec.nextAllowedAt || 0)) return false;
    let ok = false;
    try {
      const h = await modeHash(String(pin == null ? "" : pin), "real", unb64(rec.modes.real.salt));
      ok = constEq(h, rec.modes.real.hash);
    } catch { ok = false; }
    if (!ok) {
      const failures = (rec.failures || 0) + 1;
      const next = nowFn() + BACKOFF_MS[Math.min(failures - 1, BACKOFF_MS.length - 1)];
      await storage.put(REC_KEY, { ...rec, failures, nextAllowedAt: next });
      return false;
    }
    await storage.del(REC_KEY);
    return true;
  }

  // ت17: المسح الشامل — كل قواعد yijeeb* (الحقيقي/الخزنة/القفل/المخادع) +
  // مفاتيح yijeeb* في localStorage فقط (غير yijeeb لا يُمس) + الكاش.
  // بلا استرداد — سلوك مقصود موثق. env قابل للحقن للاختبارات.
  async function wipeAll(env) {
    const e = env || {};
    const dbs = e.dbs || (typeof indexedDB !== "undefined"
      ? { delete: (n) => indexedDB.deleteDatabase(n) }
      : null);
    const ls = e.ls || (typeof localStorage !== "undefined" ? localStorage : null);
    const cs = e.caches || (typeof caches !== "undefined" ? caches : null);
    if (dbs) for (const n of WIPE_DBS) { try { dbs.delete(n); } catch { /* */ } }
    if (ls) {
      const keys = [];
      for (let i = 0; i < ls.length; i++) keys.push(ls.key(i));
      for (const k of keys) if (k && k.startsWith("yijeeb")) ls.removeItem(k);
    }
    if (cs) { try { for (const n of await cs.keys()) await cs.delete(n); } catch { /* */ } }
    return true;
  }

  return {
    enable, unlock, disable, status, wipeAll,
    setStorage, useIdb, setClock, memoryAdapter,
    PBKDF2_ITER, BACKOFF_MS, REC_KEY, DB_NAME, DECOY_DB, WIPE_DBS, MODES,
  };
});
