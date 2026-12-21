"use strict";
/* ============================================================
   W5.2 (CR-007 — الإغلاق الكامل): سجل المرسل mk لا يُكتب نصيًا إلى
   localStorage عند قفل الخزنة — ذاكرة جلسة متطايرة تحفظ الصدى الحي
   (عقد smoke.e2e.js:224: المرسل يرى رسالته في الجلسة نفسها بلا إعادة
   تحميل). اختبارات سلوكية على app/prekeys.js الحقيقي في Node.
   الكود القديم: mk كان يُكتب localStorage نصًا — كل عقد هنا يفشل عليه
   (القراءة من localStorage كانت تنجح، والنص كان يبقى على القرص).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert/strict");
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

test("CR-007: خزنة مقفلة — mk لا يلمس localStorage إطلاقًا والصدى الحي يعمل من RAM", async () => {
  vaultOn = false;
  ls.clear();
  const mkName = "yijeeb-dr-mk:c1:u2";
  const mkLog = [{ s: 1, h: "header-b64", ct: "ciphertext-b64" }];
  await YijPrekeys.storeSet(mkName, mkLog);
  assert.equal(ls.get(mkName), undefined, "القرص نصيًا: ممنوع — كان الكود القديم يكتبه هنا");
  assert.deepEqual(await YijPrekeys.storeGet(mkName), mkLog, "الصدى الحي يعمل — من ذاكرة الجلسة لا القرص");
});

test("CR-007: خزنة مقفلة — rk يبقى مرفوضًا كما في PR #47 (لا تراجع)", async () => {
  vaultOn = false;
  ls.clear();
  const rkName = "yijeeb-dr-rk:c1:u2";
  await YijPrekeys.storeSet(rkName, [{ h: "x" }]);
  assert.equal(ls.get(rkName), undefined, "rk لا يُكتب نصًا");
  assert.equal(await YijPrekeys.storeGet(rkName), null, "rk لا يعود من أي مكان عند قفل الخزنة");
});

test("CR-007: خزنة مفتوحة — mk يذهب للخزنة المشفرة حصرًا (الأولوية العليا لم تتأثر)", async () => {
  vaultOn = true;
  vaultData.clear();
  ls.clear();
  const mkName = "yijeeb-dr-mk:c9:u9";
  const mkLog = [{ s: 2, h: "hh" }];
  await YijPrekeys.storeSet(mkName, mkLog);
  assert.equal(ls.get(mkName), undefined, "لا نص على القرص حتى بخزنة مفتوحة");
  assert.deepEqual(vaultData.get(mkName), mkLog, "المخزن المشفر هو الوجهة");
  assert.deepEqual(await YijPrekeys.storeGet(mkName), mkLog);
  vaultOn = false;
});

test("CR-007: الإرث النصي القديم يُقرأ حصرًا — لا كتابة فوقه عند قفل الخزنة", async () => {
  vaultOn = false;
  ls.clear();
  const mkName = "yijeeb-dr-mk:legacy:u1";
  const legacy = [{ s: 0, h: "old-from-before-W5.2" }];
  ls.set(mkName, JSON.stringify(legacy)); // بقايا نسخة قديمة على القرص
  assert.deepEqual(await YijPrekeys.storeGet(mkName), legacy, "الإرث يُقرأ — لا فقدان لما كُتب قبل الترقية");
  await YijPrekeys.storeSet(mkName, [{ s: 1, h: "new" }]);
  assert.equal(JSON.parse(ls.get(mkName)).length, 1, "الإرث لم يُزد عليه نصيًا — الكتابة الجديدة في RAM");
  assert.deepEqual(await YijPrekeys.storeGet(mkName), [{ s: 1, h: "new" }]);
});

test("CR-007: clearSessionMk يفرغ الذاكرة — والخروج يمسحها (لا مفاتيح تظل في التبويب)", async () => {
  vaultOn = false;
  ls.clear();
  const mkName = "yijeeb-dr-mk:exit:u1";
  await YijPrekeys.storeSet(mkName, [{ s: 3, h: "hh" }]);
  assert.deepEqual(await YijPrekeys.storeGet(mkName), [{ s: 3, h: "hh" }]);
  YijPrekeys.clearSessionMk();
  assert.equal(await YijPrekeys.storeGet(mkName), null, "بعد التفريغ: لا شيء في RAM ولا جديد على القرص");
  assert.equal(ls.get(mkName), undefined);
});

test("CR-007: ذاكرة mk مقصوصة بآخر 300 قيد (نفس حد السجل الموثق) وتصدير clearSessionMk موجود", async () => {
  vaultOn = false;
  ls.clear();
  const mkName = "yijeeb-dr-mk:cap:u1";
  const big = Array.from({ length: 400 }, (_, i) => ({ s: i, h: "h" + i }));
  await YijPrekeys.storeSet(mkName, big);
  const got = await YijPrekeys.storeGet(mkName);
  assert.equal(got.length, 300, "السقف الموثق 300 لكل اتجاه — الذاكرة لا تinflate");
  assert.equal(got[0].s, 100, "الأحدث يبقى — الأقدم يُقص");
  assert.equal(typeof YijPrekeys.clearSessionMk, "function", "clearSessionMk مصدَّرة لمسار الخروج في app.js");
});

test("CR-007-ربط: leaveApp في app.js يستدعي clearSessionMk عند تسجيل الخروج", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const ROOT = path.resolve(__dirname, "../..");
  const src = fs.readFileSync(path.join(ROOT, "app/app.js"), "utf8");
  const idx = src.indexOf("async function leaveApp()");
  assert.ok(idx > 0, "leaveApp موجودة");
  const body = src.slice(idx, idx + 2500);
  assert.ok(body.includes("YijPrekeys.clearSessionMk()"), "الخروج يفرغ ذاكرة mk — كان تبقى في RAM التبويب");
});
