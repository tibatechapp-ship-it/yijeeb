"use strict";
/* ============================================================
   عقد عزل DATA_DIR (W7 — درس المراجعة الشاملة 2026-12-22/23):
   أي ملف اختبار يحمل db.js أو auth.js داخل العملية يجب أن يضبط
   process.env.DATA_DIR على مجلد مؤقت قبل التحميل — وإلا افتتح
   قاعدة متبقية في مجلد data الافتراضي من تشغيل سابق (فسدّ 25
   إخفاقًا يوم المراجعة حتى نُظّف المجلد يدويًا). قاعدة المجلد
   الافتراضي هي تشغيلية للخادم لا للاختبارات؛ هذا العقد يحول
   الدرس من ملاحظة مراجعة إلى شرط CI دائم يفشل صراحةً.
   فحص نصي متعمد كما في migration-guard: المصدر هو مصدر الحقيقة.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");

test("عقد العزل: كل محمّل داخل-العملية لـdb/auth يضبط DATA_DIR قبل التحميل", () => {
  const dir = __dirname;
  const offenders = [];
  for (const f of fs.readdirSync(dir).filter((n) => n.endsWith(".test.js")).sort()) {
    const src = fs.readFileSync(path.join(dir, f), "utf8");
    // محمّل داخل-العملية: أي require لمسار الوالدين (نقطتان-slash) ينتهي بـ db أو auth
    // — المطابقة على النمط أعلاه حصرًا؛ أما استدعاء المسار النسبي داخل نص سكربت فرعي
    // (spawn -e مثل account-delete-encrypted) فليس تحميلًا داخل-العملية ولا يطابق النمط
    const loadsInProcess = /require\("\.\.\/(db|auth)"\)/.test(src);
    const isolates = /process\.env\.DATA_DIR\s*=/.test(src);
    if (loadsInProcess && !isolates) offenders.push(f);
  }
  assert.deepStrictEqual(
    offenders,
    [],
    "ملفات اختبار تحمّل db/auth داخل-العملية بلا عزل DATA_DIR: " + offenders.join(", ")
  );
});
