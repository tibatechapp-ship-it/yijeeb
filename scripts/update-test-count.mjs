#!/usr/bin/env node
"use strict";
/* P0-05 — مزامنة عدد الاختبارات في README مع تشغيل CI الفعلي.
   الاستخدام: node scripts/update-test-count.mjs <ملف مخرجات node --test>
   يقرأ سطر «tests N» (TAP أو spec) ولا يلمس README عند وجود إخفاقات.
   ثم يفشل خطوة CI التالية على `git diff --exit-code README.md` إن كانت القيمة قديمة. */
import fs from "node:fs";

const file = process.argv[2] || "/tmp/test-out.txt";
let out = "";
try {
  out = fs.readFileSync(file, "utf8");
} catch {
  console.error(`[test-count] لا يمكن قراءة ${file}`);
  process.exit(1);
}
const tests = out.match(/(?:ℹ|#)\s*tests\s+(\d+)/);
const fail = out.match(/(?:ℹ|#)\s*fail\s+(\d+)/);
if (!tests) {
  console.error("[test-count] لا سطر tests في المخرجات — تخطٍ بلا تعديل");
  process.exit(1);
}
if (fail && Number(fail[1]) > 0) {
  console.log(`[test-count] فيه ${fail[1]} إخفاقًا — لا تحديث للعدد`);
  process.exit(0);
}
const n = Number(tests[1]);
const readme = fs.readFileSync("README.md", "utf8");
const re = /# الاختبارات \(\d+ اختبارًا\)/;
if (!re.test(readme)) {
  console.error("[test-count] سطر README بالصيغة «# الاختبارات (N اختبارًا)» غير موجود");
  process.exit(1);
}
fs.writeFileSync("README.md", readme.replace(re, `# الاختبارات (${n} اختبارًا)`));
console.log(`[test-count] README → ${n} اختبارًا`);
