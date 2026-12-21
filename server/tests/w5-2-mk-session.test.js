"use strict";
/* ============================================================
   W5.2 (CR-007 — دليل تجربة حية): كان الهدف إزاحة mk من القرص لذاكرة
   جلسة متطايرة (إغلاق كامل لنافذة FS النصية). التجربة فشلت أمام البوابة
   الحية: smoke.e2e.js:265-273 (عقد الاستمرارية) يعيد تحميل الطرفين
   ويطالب بفك التاريخ كاملًا بخزنة مقفلة — ذاكرة RAM تحمي الصدى الحي
   (سطر 224) فقط وتكسر عقد التاريخ بعد التحميل (فشل e2e فعلي في CI ثم
   تراجع موثق). هذا الملف يحول الدرس إلى عقد انحدار:
   - mk يبقى مكتوبًا (عقد «المرسل يرى رسالته» عبر إعادة التحميل).
   - rk يبقى مرفوضًا (عقد PR #47).
   - الإغلاق الكامل لنافذة mk النصية يبقى مسار تغليفة mk لجهاز المرسل
     داخل d (P1 موثق) — لا إزالة الاستمرارية.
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

test("CR-007-عقد الاستمرارية (W5.2): mk يبقى مكتوبًا بخزنة مقفلة — عقد «المرسل يرى رسالته» بعد إعادة التحميل", async () => {
  vaultOn = false;
  ls.clear();
  const mkName = "yijeeb-dr-mk:c1:u2";
  const mkLog = [{ s: 1, h: "header-b64", ct: "ciphertext-b64" }];
  await YijPrekeys.storeSet(mkName, mkLog);
  const persisted = ls.get(mkName);
  assert.ok(persisted, "mk يجب أن يبقى على القرص — ذاكرة RAM فقط كسرت smoke.e2e.js:267 (فشل e2e فعلي ثم تراجع موثق)");
  assert.deepEqual(JSON.parse(persisted), mkLog, "وبالقيمة نفسها — التاريخ يعاد فكه بعد reload بخزنة مقفلة");
  assert.deepEqual(await YijPrekeys.storeGet(mkName), mkLog);
});

test("CR-007: rk يبقى مرفوضًا (عقد PR #47 محفوظ — لا تراجع عنه)", async () => {
  vaultOn = false;
  ls.clear();
  const rkName = "yijeeb-dr-rk:c1:u2";
  await YijPrekeys.storeSet(rkName, [{ h: "x" }]);
  assert.equal(ls.get(rkName), undefined, "rk لا يُكتب نصًا");
  assert.equal(await YijPrekeys.storeGet(rkName), null, "rk لا يعود من أي مكان عند قفل الخزنة");
});

test("CR-007: خزنة مفتوحة — mk يذهب للخزنة المشفرة حصرًا (الأولوية العليا)", async () => {
  vaultOn = true;
  vaultData.clear();
  ls.clear();
  const mkName = "yijeeb-dr-mk:c9:u9";
  const mkLog = [{ s: 2, h: "hh" }];
  await YijPrekeys.storeSet(mkName, mkLog);
  assert.equal(ls.get(mkName), undefined, "لا نص على القرص بخزنة مفتوحة");
  assert.deepEqual(vaultData.get(mkName), mkLog, "المخزن المشفر هو الوجهة");
  assert.deepEqual(await YijPrekeys.storeGet(mkName), mkLog);
  vaultOn = false;
});

test("CR-007-درس W5.2: لا ذاكرة جلسة سرية لmk ولا clearSessionMk — التراجع موثق بالدليل", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const ROOT = path.resolve(__dirname, "../..");
  const src = fs.readFileSync(path.join(ROOT, "app/prekeys.js"), "utf8");
  const body = src.slice(src.indexOf("async function storeSet(name, val)"));
  const storeEnd = body.indexOf("\n  // مفتاح توقيع الحساب");
  const block = body.slice(0, storeEnd > 0 ? storeEnd : 3000);
  assert.equal(block.includes("_mkSessionCache"), false,
    "تجربة ذاكرة الجلسة أُبعدت بالدليل الحي — لا عودة لها بلا حل عقد الاستمرارية (تغليفة mk لجهاز المرسل)");
  assert.equal(block.includes("localStorage.setItem(name, JSON.stringify(val))"), true,
    "مسار mk النصي يبقى حيًا لعقد التاريخ بعد التحميل");
  assert.equal(typeof YijPrekeys.clearSessionMk, "undefined", "بلا واجهة تفريغ وهمية — القرار الموثق في التعليق والسجل");
  assert.ok(block.includes("smoke.e2e.js:265-273"), "الدليل الحي موثق في التعليق نفسه — لا صمت على القرار");
});
