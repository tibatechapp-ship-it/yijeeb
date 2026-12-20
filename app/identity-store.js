"use strict";
/* ============================================================
   W3 (CR-009/P1-6 + مراجعة Gemini 2026-12-21): مخزن الهوية الموحد —
   المفتاح الخاص للهوية هو «قاعدة البيانات المحلية» للعميل، وكان يُكتب
   نصًا صريحًا في IndexedDB افتراضيًا (CR-009). الترتيب الجديد:
     1) عبارة القفل الصريحة (إن فُعّلت — تشفير PBKDF2 كما هو).
     2) الخزنة بمفتاح الجهاز غير القابل للاستخراج (الافتراضي بعد W3).
     3) fallback نصي فقط عندما تكون الخزنة غير متاحة (جلسة مخادعة/فشل
        تهيئة) — موثق ومعلن، والبقايا النصية القديمة تُرحَّل للخزنة
        وتُمحى عند أول قراءة ناجحة.
   العقد (tests/identity-store.test.js) يفشل على أي كتابة نصية صريحة
   في المسار الافتراضي — هذا هو شرط قبول P1-6 حرفيًا.
   ============================================================ */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.YijIdentityStore = factory();
})(typeof self !== "undefined" ? self : this, function () {
  const ITEM = "identity";

  function create(deps) {
    const idb = deps.idb;               // { get(name), put(name, val), del(name) } — كلها async
    const vault = deps.vault || null;   // YijVault — isUnlocked(), get(), put()
    const cryptoDeps = deps.crypto || null; // derivePasswordKey/encryptJson/decryptJson/b64
    const alertFn = deps.alert || (() => {});
    const promptFn = deps.prompt || (() => null);
    const t = deps.t || ((k) => k);
    let lockPass = null;

    async function store(kp) {
      if (lockPass) {
        const saltB64 = cryptoDeps.b64(crypto.getRandomValues(new Uint8Array(16)));
        const key = await cryptoDeps.derivePasswordKey(lockPass, saltB64);
        const payload = await cryptoDeps.encryptJson(key, kp);
        await idb.put("myKeypair", { encrypted: true, salt: saltB64, iterations: 600000, ...payload });
        return "passphrase";
      }
      if (vault && vault.isUnlocked()) {
        await vault.put(ITEM, kp);
        await idb.del("myKeypair").catch(() => {}); // أي نص صريح قديم يمحى فورًا
        return "vault";
      }
      // fallback موثق: خزنة غير متاحة — السلوك القديم (لا نجعل فقدان الخزنة يفقد الهوية)
      await idb.put("myKeypair", kp);
      return "plain";
    }

    async function load() {
      const blob = await idb.get("myKeypair");
      if (blob && blob.encrypted) {
        for (let i = 0; i < 2; i++) {
          const pass = promptFn(t("lockAskPass"));
          if (!pass) return { kp: null, via: "cancelled" };
          try {
            const key = await cryptoDeps.derivePasswordKey(pass, blob.salt, blob.iterations);
            const kp = await cryptoDeps.decryptJson(key, blob);
            lockPass = pass;
            return { kp, via: "passphrase" };
          } catch { alertFn(t("lockBadPass")); }
        }
        return { kp: null, via: "locked" };
      }
      if (vault && vault.isUnlocked()) {
        try {
          const v = await vault.get(ITEM);
          if (v) return { kp: v, via: "vault" };
        } catch { /* بنية تالفة — نكمل للترحيل */ }
        if (blob) {
          try {
            await vault.put(ITEM, blob);
            await idb.del("myKeypair");
            return { kp: blob, via: "migrated" };
          } catch { /* فشل التغليف — لا نمسح النص القديم */ }
        }
      }
      return { kp: blob || null, via: "plain" };
    }

    return { store, load, lockPass: () => lockPass, setLockPass: (p) => { lockPass = p; }, ITEM };
  }

  return { create, ITEM };
});
