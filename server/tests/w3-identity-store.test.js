"use strict";
/* ============================================================
   W3: مخزن الهوية الموحد (CR-009/P1-6) — شرط القبول حرفيًا:
   «اختبار يفشل إذا كُتب myKeypair نصيًا» في المسار الافتراضي.
   1) الخزنة مفتوحة ⇒ store يكتب في الخزنة ويمسح أي نص صريح من idb.
   2) بقايا نص صريح قديمة ⇒ ترحيل صامت للخزنة ومسح عند أول قراءة.
   3) عبارة القفل الصريحة تظل مسارًا مشفرًا بأولوية أعلى.
   4) الخزنة غير متاحة فقط = fallback نصي (مسار موثق)، والاختبار يثبت
      أنه لا يُسلك إلا في تلك الحالة حصرًا.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const YijIdentityStore = require("../../app/identity-store.js");

// YijCrypto مبسط على webcrypto الحقيقي — نفس عقود encryptJson/derivePasswordKey
function makeCryptoDeps() {
  return {
    b64: (u8) => Buffer.from(u8).toString("base64"),
    async derivePasswordKey(pass, saltB64, iterations = 600000) {
      const enc = new TextEncoder();
      const km = await crypto.subtle.importKey("raw", enc.encode(pass), "PBKDF2", false, ["deriveKey"]);
      return crypto.subtle.deriveKey(
        { name: "PBKDF2", salt: Buffer.from(saltB64, "base64"), iterations, hash: "SHA-256" },
        km, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
      );
    },
    async encryptJson(key, obj) {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
      return { iv: Buffer.from(iv).toString("base64"), ct: Buffer.from(ct).toString("base64") };
    },
    async decryptJson(key, blob) {
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: Buffer.from(blob.iv, "base64") }, key, Buffer.from(blob.ct, "base64"));
      return JSON.parse(new TextDecoder().decode(pt));
    },
  };
}

function makeIdb() {
  const store = new Map();
  const writes = [];
  return {
    store, writes,
    async get(k) { return store.get(k) ?? null; },
    async put(k, v) { writes.push({ k, v }); store.set(k, v); return true; },
    async del(k) { store.delete(k); return true; },
  };
}

function makeVault(unlocked) {
  const items = new Map();
  return {
    items,
    isUnlocked: () => unlocked,
    async get(n) { if (!unlocked) throw new Error("vault locked"); return items.get(n) ?? null; },
    async put(n, v) { if (!unlocked) throw new Error("vault locked"); items.set(n, JSON.parse(JSON.stringify(v))); return true; },
  };
}

const KP = { publicKey: "PK_TEST", privateKey: "SK_TEST_SECRET", createdAt: 1 };

test("المسار الافتراضي: الخزنة مفتوحة ⇒ لا كتابة نصية صريحة إطلاقًا (شرط القبول P1-6)", async () => {
  const idb = makeIdb();
  const vault = makeVault(true);
  const st = YijIdentityStore.create({ idb, vault, crypto: makeCryptoDeps() });
  const via = await st.store(KP);
  assert.equal(via, "vault");
  assert.ok(vault.items.get("identity"), "الهوية في الخزنة");
  assert.equal(idb.store.get("myKeypair"), undefined, "لا نص صريح في IndexedDB");
  assert.ok(!idb.writes.some((w) => w.k === "myKeypair" && w.v && w.v.privateKey === KP.privateKey),
    "شرط القبول: أي كتابة نصية للمفتاح الخاص تفشل هنا");
  // القراءة تعيد الهوية كاملة
  const { kp, via: loadVia } = await st.load();
  assert.equal(loadVia, "vault");
  assert.deepEqual(kp, KP);
});

test("الترحيل الصامت: بقايا نص صريح تُغلف وتُمحى عند أول قراءة", async () => {
  const idb = makeIdb();
  await idb.put("myKeypair", KP); // حالة قديمة (قبل W3)
  const vault = makeVault(true);
  const st = YijIdentityStore.create({ idb, vault, crypto: makeCryptoDeps() });
  const { kp, via } = await st.load();
  assert.equal(via, "migrated");
  assert.deepEqual(kp, KP);
  assert.ok(vault.items.get("identity"), "غُلفت في الخزنة");
  assert.equal(idb.store.get("myKeypair"), undefined, "النص الصريح مُسح");
});

test("عبارة القفل الصريحة تظل الأعلى أولوية (مسار مشفر كما هو)", async () => {
  const idb = makeIdb();
  const vault = makeVault(true);
  const st = YijIdentityStore.create({ idb, vault, crypto: makeCryptoDeps() });
  st.setLockPass("my-lock-passphrase");
  const via = await st.store(KP);
  assert.equal(via, "passphrase");
  const blob = idb.store.get("myKeypair");
  assert.ok(blob && blob.encrypted, "blob مشفر");
  assert.notEqual(JSON.stringify(blob).includes("SK_TEST_SECRET"), true, "لا مفتاح خاص صريح");
  // قراءة بعبارة صحيحة تعيد الهوية
  const rt = YijIdentityStore.create({ idb, vault, crypto: makeCryptoDeps(), prompt: () => "my-lock-passphrase" });
  const { kp } = await rt.load();
  assert.deepEqual(kp, KP);
});

test("الخزنة غير متاحة فقط ⇒ fallback نصي موثق (ولا يُسلك إليه غيرها)", async () => {
  const idb = makeIdb();
  const vault = makeVault(false);
  const st = YijIdentityStore.create({ idb, vault, crypto: makeCryptoDeps() });
  const via = await st.store(KP);
  assert.equal(via, "plain");
  assert.ok(idb.store.get("myKeypair"), "fallback الحالة الموثقة الوحيدة");
});
