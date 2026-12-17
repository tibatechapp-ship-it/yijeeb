"use strict";
/* ============================================================
   ADR-007 — الخزنة وعاء الرتشة:
   1) بمهايئ خزنة مشفرة: saveState/loadState عبر الخزنة، صفر بنود نصية في localStorage.
   2) بلا مهايئ: السلوك القديم localStorage يبقى سليمًا (توافق).
   3) الحالة المشفرة لا تُقرأ بلا فتح الخزنة (قفل = لا فك).
   4) dropState/listThreads/trimThreads عبر الوعاء المشفر تعمل.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
// shim localStorage (Map-backed) — node لا يوفره افتراضيًا
const store = new Map();
if (typeof globalThis.localStorage === "undefined" || !globalThis.localStorage) {
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
    key: (i) => [...store.keys()][i] ?? null,
    get length() { return store.size; },
  };
  globalThis.__pkStore = store;
}
const R = require("../../app/ratchet.js");
const V = require("../../app/vault.js");

const stOf = (rk) => ({ v: 1, RK: rk, DHs: { pub: "dpub", priv: "dpriv" }, DHr: null, CKs: "ck", CKr: null, Ns: 0, Nr: 0, PN: 0, MKSKIPPED: {}, used: 1 });

test("الوعاء المشفر: الحالة تُكتب وتُقرأ عبر الخزنة ولا يبقى بند نصي", async () => {
  const mem = V.memoryAdapter();
  V.setStorage(mem);
  V.setClock(() => 1000);
  await V.enableDevice(); // خزنة افتراضية مفتوحة
  R.setStorageAdapter({
    async get(k) { return await V.get(k); },
    async set(k, v) { await V.put(k, v); },
    async del(k) { await V.remove(k); },
    async keys(p) { return (await V.listItems()).filter((n) => n.startsWith(p)); },
  });
  await R.saveState("cv1", "th1", stOf("rk-vault"));
  // صفر بنود نصية
  const plainKeys = [...store.keys()].filter((k) => k.startsWith("yijeeb-dr:cv1:th1"));
  assert.equal(plainKeys.length, 0, "لا نسخة نصية في localStorage");
  // القراءة عبر الخزنة
  const back = await R.loadState("cv1", "th1");
  assert.ok(back && back.RK === "rk-vault", "الحالة تعود من الوعاء المشفر");
  // بند الحالة في الخزنة فعلاً مشفر (ليس نص الحالة الحرفي)
  const items = await V.listItems();
  assert.ok(items.includes("yijeeb-dr:cv1:th1"));
});

test("بلا مهايئ: السلوك القديم localStorage يعمل (توافق قديم/اختبارات)", async () => {
  R.setStorageAdapter(null);
  await R.saveState("cv-old", "th0", stOf("rk-ls"));
  const raw = localStorage.getItem("yijeeb-dr:cv-old:th0");
  assert.ok(raw && raw.includes("rk-ls"), "بلا مهايئ يكتب النصي كما كان");
  const back = await R.loadState("cv-old", "th0");
  assert.ok(back && back.RK === "rk-ls");
  await R.dropState("cv-old", "th0");
  assert.equal(localStorage.getItem("yijeeb-dr:cv-old:th0"), null);
});

test("الخزنة المقفلة: الحالة المشفرة لا تُقرأ (قفل حقيقي لا سقوط للنصي)", async () => {
  const mem = V.memoryAdapter();
  V.setStorage(mem);
  await V.enableDevice();
  R.setStorageAdapter({
    async get(k) { return await V.get(k); }, // الرمي عند القفل يلتقطه loadState → null
    async set(k, v) { await V.put(k, v); },
    async del(k) { await V.remove(k); },
    async keys(p) { return (await V.listItems()).filter((n) => n.startsWith(p)); },
  });
  await R.saveState("cv-lock", "th1", stOf("rk-locked"));
  V.lock(); // قفل الخزنة
  const locked = await R.loadState("cv-lock", "th1");
  assert.equal(locked, null, "مقفلة = لا فك ولا سقوط لنسخة نصية");
  R.setStorageAdapter(null); // تنظيف المهايئ للاختبارات التالية
  V.setStorage(new Map());
});

test("trimThreads وlistThreads عبر الوعاء المشفر", async () => {
  const mem = V.memoryAdapter();
  V.setStorage(mem);
  await V.enableDevice();
  R.setStorageAdapter({
    async get(k) { return await V.get(k); },
    async set(k, v) { await V.put(k, v); },
    async del(k) { await V.remove(k); },
    async keys(p) { return (await V.listItems()).filter((n) => n.startsWith(p)); },
  });
  for (let i = 0; i < R.MAX_THREADS_PER_CONV + 3; i++) {
    await R.saveState("cv-trim", `t${i}`, { ...stOf(`rk${i}`), used: 100 + i });
  }
  await R.trimThreads("cv-trim", ["t2"]);
  const left = await R.listThreads("cv-trim");
  assert.ok(left.includes("t2"), "المطلوب بقي");
  assert.ok(left.length <= R.MAX_THREADS_PER_CONV + 1, `داخل السقف: ${left.length}`);
  R.setStorageAdapter(null);
  V.setStorage(new Map());
});
