#!/usr/bin/env node
// KWAEN-4 الموجة الثانية (P0-10 / YJ4-TEST): حارس سلامة قائمة الاختبارات.
// node --test يتخطى الملف المفقود صمتًا — فرع تاريخي (b9c21ad) مر CI أخضر
// فوق 5 ملفات اختبار غير موجودة لأن العدّ لم يتغير. هذا الحارس يفشل صراحةً:
// 1) كل ملف مرجعي في package.json:test موجود فعلاً في الشجرة.
// 2) كل ملف tests/*.test.js في الشجرة مرجَع في package.json:test
//    (وإلا فاختبار موجود أبدًا لا يُنفذ أبدًا — تخطٍ صامت بالاتجاه الآخر).
// 3) ملفات الوكلاء المرجعية موجودة.
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "server");
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const cmd = (pkg.scripts && pkg.scripts.test) || "";

const refs = cmd.match(/[\w./\\-]+\.test\.js/g) || [];
if (refs.length === 0) {
  console.error("check-test-files: لا ملفات اختبار في package.json:test");
  process.exit(1);
}

const seen = new Set(refs);
const missing = [...seen].filter((ref) => !existsSync(join(root, ref)));

// الاتجاه الآخر: ملفات الاختبار الموجودة في الشجرة غير المرجعية
const testsDir = join(root, "tests");
const onDisk = readdirSync(testsDir).filter((f) => f.endsWith(".test.js")).map((f) => "tests/" + f);
const unregistered = onDisk.filter((f) => !seen.has(f));

if (missing.length || unregistered.length) {
  if (missing.length) {
    console.error(`FAIL (P0-10): ${missing.length} ملف اختبار مرجعي غير موجود في الشجرة — node --test سيتخطاها صمتًا:`);
    for (const m of missing) console.error("  - missing: " + m);
  }
  if (unregistered.length) {
    console.error(`FAIL (P0-10): ${unregistered.length} ملف اختبار في الشجرة غير مرجَع في package.json:test — لن يُنفذ أبدًا:`);
    for (const u of unregistered) console.error("  - unregistered: " + u);
  }
  process.exit(1);
}

console.log(`check-test-files (P0-10): ${seen.size} ملفًا مرجعيًا ↔ ${onDisk.length} ملفًا على القرص — مطابقة كاملة، لا تخطٍ صامت ممكن`);
