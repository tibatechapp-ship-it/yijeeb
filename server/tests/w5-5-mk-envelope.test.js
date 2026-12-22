"use strict";
/* ============================================================
   W5.5 (CR-007 / P1-4 — الإغلاق الكامل): حارس mk عند حد التخزين.
   قبل هذه الموجة كان سجل المرسل `yijeeb-dr-mk:<conv>` يُكتب بمفتاح
   الرسالة نصًا على القرص عند خزنة مقفلة (smoke.e2e.js:224 يمنع منعه لأن
   صدى المرسل يعتمد عليه، و265-273 يمنع إزاحته لذاكرة RAM لأن التاريخ يُفك
   بعد إعادة التحميل). الإغلاق: الحارس في storeSet/storeGet داخل
   prekeys.js — أي عنصر يحمل mk نصيًا يُختم إلى `mkw` (تغليفة ECDH بنفس
   شكل عناصر d: wk/iv/spk) لمفتاح جهاز المرسل قبل أي مسار تخزين (خزنة أو
   localStorage)، وعند القراءة يُفك بمفتاح الجهاز الخاص (IndexedDB خارج
   الخزنة) فيُعاد لحامل mk نصيًا في الذاكرة حصرًا — عقد app.js بقي كما هو
   بلا تعديل واحد في مساري sealRatchet/openOwnRatchet.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const YijCrypto = require("../../app/crypto.js");
globalThis.YijCrypto = YijCrypto;
const YijPrekeys = require("../../app/prekeys.js");

const ls = new Map();
globalThis.localStorage = {
  getItem: (k) => (ls.has(k) ? ls.get(k) : null),
  setItem: (k, v) => ls.set(k, String(v)),
  removeItem: (k) => ls.delete(k),
};
let vaultOn = false;
const vaultData = new Map();
globalThis.YijVault = {
  isUnlocked: () => vaultOn,
  get: async (k) => (vaultData.has(k) ? vaultData.get(k) : null),
  put: async (k, v) => { vaultData.set(k, v); },
  remove: async (k) => { vaultData.delete(k); },
};

async function boot(devKp) {
  YijPrekeys.init({
    state: {},
    api: async () => ({}),
    ensureDeviceKeypair: async () => devKp,
  });
}
function mkStr() { return YijCrypto.b64(crypto.getRandomValues(new Uint8Array(32))); }

test("W5.5-عقد الكتابة: storeSet يختم كل mk نصي إلى mkw قبل القرص — خزنة مقفلة بلا أثر نصي", async () => {
  vaultOn = false;
  ls.clear();
  const devKp = await YijCrypto.genKeypair();
  await boot(devKp);
  const mk1 = mkStr(), mk2 = mkStr();
  // نفس مسار sealRatchet حرفيًا: قراءة السجل ثم دفع عنصر جديد بمفتاح نصي
  const k = "yijeeb-dr-mk:conv-1";
  await YijPrekeys.storeSet(k, [{ t: 1, n: 0, dh: "dh0", mk: mk1 }]);
  await YijPrekeys.storeSet(k, [...(await YijPrekeys.storeGet(k)) || [], { t: 2, n: 1, dh: "dh1", mk: mk2 }]);
  const persisted = ls.get(k);
  assert.ok(persisted, "السجل يبقى على القرص (استمرارية التاريخ بعد إعادة التحميل)");
  assert.equal(persisted.includes(mk1), false, "لا mk نصي (الأول) في المخزن");
  assert.equal(persisted.includes(mk2), false, "لا mk نصي (الثاني) في المخزن");
  const entries = JSON.parse(persisted);
  assert.equal(entries.length, 2, "العنصران محفوظان");
  for (const e of entries) {
    assert.equal(typeof e.mkw.wk, "string", "wk بنفس اسم حقل d");
    assert.equal(typeof e.mkw.iv, "string", "iv موجود");
    assert.equal(e.mkw.spk, devKp.publicKey, "spk = مفتاح جهاز المرسل نفسه");
    assert.equal(JSON.stringify(e).includes(mk1), false, "وليس داخل العنصر");
  }
  // والفك يعمل بعد إعادة التحميل بمفتاح الجهاز (خارج الخزنة)
  const back = await YijPrekeys.storeGet(k);
  assert.deepEqual(back.map((e) => e.mk), [mk1, mk2], "التاريخ يُفك بعد التحميل بخزنة مقفلة — عقد «المرسل يرى رسالته»");
});

test("W5.5-عقد عقد app.js: find على t/n/dh يعمل وmk يعاد نصيًا في الذاكرة حصرًا", async () => {
  vaultOn = false;
  ls.clear();
  await boot(await YijCrypto.genKeypair());
  const mk = mkStr();
  const k = "yijeeb-dr-mk:conv-2";
  await YijPrekeys.storeSet(k, [{ t: 42, n: 7, dh: "dh-x", mk }]);
  const log = await YijPrekeys.storeGet(k);
  const hit = log.find((e) => e.t === 42 && e.n === 7 && e.dh === "dh-x");
  assert.ok(hit, "العنصر يجد بنفس منطق openOwnRatchet");
  assert.equal(hit.mk, mk, "decryptWithStoredMk(hit.mk) يستلم مفتاح الرسالة");
  // والقرص يظل معتمًا
  assert.equal(ls.get(k).includes(mk), false, "وليس على القرص");
});

test("W5.5-عقد العزل: مفتاح جهاز آخر لا يفك التغليفة — فشل مغلق بلا سقوط نصي", async () => {
  const owner = await YijCrypto.genKeypair();
  const intruder = await YijCrypto.genKeypair();
  vaultOn = false;
  ls.clear();
  await boot(owner);
  const mk = mkStr();
  const k = "yijeeb-dr-mk:conv-3";
  await YijPrekeys.storeSet(k, [{ t: 1, n: 0, dh: "d", mk }]);
  await boot(intruder); // مهاجم يملك القرص بلا مفتاح الجهاز
  const log = await YijPrekeys.storeGet(k);
  assert.equal(log[0].mk, undefined, "لا فك بلا مفتاح الجهاز الخاص");
  assert.ok(log[0].mkw && log[0].mkw.wk, "التغليفة تبقى مغلقة على القرص");
  assert.equal(ls.get(k).includes(mk), false);
});

test("W5.5-عقد الهجرة: السجل النصي القديم (قبل W5.5) يُقرأ ثم يُختم عند أول كتابة تالية", async () => {
  vaultOn = false;
  ls.clear();
  await boot(await YijCrypto.genKeypair());
  const oldMk = mkStr();
  const k = "yijeeb-dr-mk:conv-4";
  // سجل نصي قديم كما كتبه main قبل هذه الموجة (عبر نفس مسار app.js القديم)
  ls.set(k, JSON.stringify([{ t: 9, n: 3, dh: "dh-old", mk: oldMk }]));
  const log = await YijPrekeys.storeGet(k);
  assert.equal(log[0].mk, oldMk, "التاريخ القديم يظل مقروءًا (توافق خلفي كامل)");
  await YijPrekeys.storeSet(k, log); // أول كتابة تالية = الهجرة تلقائيًا
  assert.equal(ls.get(k).includes(oldMk), false, "بعد الهجرة لا نص على القرص");
  const after = await YijPrekeys.storeGet(k);
  assert.equal(after[0].mk, oldMk, "والقيمة القابلة للفك محفوظة بالتغليفة");
});

test("W5.5-عقد الفشل المغلق: بلا مفتاح جهاز لا يُكتب mk نصيًا ولا يُختم عنصر بلا حاجة", async () => {
  vaultOn = false;
  ls.clear();
  await boot(null);
  const mk = mkStr();
  const k = "yijeeb-dr-mk:conv-5";
  await YijPrekeys.storeSet(k, [{ t: 1, n: 0, dh: "d", mk }]);
  const persisted = JSON.parse(ls.get(k));
  assert.equal(persisted[0].mk, undefined, "لا نص احتياطي بلا مفتاح جهاز");
  assert.equal(persisted[0].mkw, undefined, "ولا تغليفة مزيّفة");
  assert.equal(persisted[0].t, 1, "العنصر الوصفي يبقى (تاريخ البنية)");
  assert.equal(typeof YijPrekeys.mkSeal, "function", "mkSeal منشورة للعقود والاستخدام المستقبلي");
});

test("W5.5-عقد الخزنة المفتوحة: الوجهة المخزنة تحمل التغليفة أيضًا — والقراءة تفكها", async () => {
  vaultOn = true;
  vaultData.clear();
  ls.clear();
  await boot(await YijCrypto.genKeypair());
  const mk = mkStr();
  const k = "yijeeb-dr-mk:conv-6";
  await YijPrekeys.storeSet(k, [{ t: 3, n: 0, dh: "d3", mk }]);
  assert.equal(ls.has(k), false, "لا نص على القرص بخزنة مفتوحة");
  const vaultVal = vaultData.get(k);
  assert.equal(JSON.stringify(vaultVal).includes(mk), false, "الخزنة نفسها تستلم التغليفة");
  assert.deepEqual((await YijPrekeys.storeGet(k))[0].mk, mk, "القراءة من الخزنة تفك التغليفة");
  vaultOn = false;
});

test("W5.5-عقد الكفاءة: إعادة الكتابة تحفظ mkw نفسه — لا ختم جديد ولا تكلفة ECDH متكررة", async () => {
  vaultOn = false;
  ls.clear();
  await boot(await YijCrypto.genKeypair());
  const mk = mkStr();
  const k = "yijeeb-dr-mk:conv-7";
  await YijPrekeys.storeSet(k, [{ t: 1, n: 0, dh: "d", mk }]);
  const wk1 = JSON.parse(ls.get(k))[0].mkw.wk;
  const log = await YijPrekeys.storeGet(k); // يعود حامل mk + mkw
  await YijPrekeys.storeSet(k, log); // إعادة كتابة كاملة كما يفعل sealRatchet عند كل إرسال
  const wk2 = JSON.parse(ls.get(k))[0].mkw.wk;
  assert.equal(wk2, wk1, "التغليفة نفسها — لا إعادة توليد");
  assert.equal((await YijPrekeys.storeGet(k))[0].mk, mk, "والقيمة سليمة");
});

test("W5.5-عقد ربط المصدر: الحارس عند حد التخزين — app.js بلا تعديل والبوابتان في prekeys.js", () => {
  const ROOT = path.resolve(__dirname, "../..");
  const app = fs.readFileSync(path.join(ROOT, "app/app.js"), "utf8");
  const seal = app.slice(app.indexOf("async function sealRatchet"), app.indexOf("async function fanoutTargets"));
  assert.ok(seal.includes("mk: wire.mk"), "مسار الإرسال يمرر mk كالمعتاد — الحارس التالقه في storeSet");
  const pre = fs.readFileSync(path.join(ROOT, "app/prekeys.js"), "utf8");
  const setBlock = pre.slice(pre.indexOf("async function storeSet(name, val)"), pre.indexOf("// W5.5 (CR-007 — الإغلاق الكامل): تغليفة مفتاح الرسالة"));
  assert.ok(setBlock.includes("MK_LOG_PREFIX.test(name)"), "storeSet يطبق الحارس على سجل المرسل حصرًا");
  assert.ok(setBlock.includes("mkWrite(val)"), "الكتابة تمر بمسار الختم");
  const getBlock = pre.slice(pre.indexOf("async function storeGet(name)"), pre.indexOf("// القراءة: عنصر بتغليفة"));
  assert.ok(getBlock.includes("mkRead"), "والقراءة تمر بمسار الفك");
  assert.ok(/yijeeb-dr-rk:/.test(setBlock), "بوابة rk (قرار PR #47) باقية");
  const rkStart = pre.indexOf("/^yijeeb-dr-rk:/");
  const rkEnd = pre.indexOf("try { localStorage.setItem(name, JSON.stringify(val))", rkStart);
  assert.ok(rkStart > 0 && rkEnd > rkStart, "بوابة rk تسبق التخزين النصي في storeSet");
  assert.ok(pre.slice(rkStart, rkEnd).includes("return;"), "rk لا يُكتب نصًا عند خزنة مقفلة");
});
