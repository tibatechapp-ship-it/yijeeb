"use strict";
/* ============================================================
   اختبار حارس ترقيم الهجرات (ADR-011): مصفوفة MIGRATIONS في db.js
   سلسلة صارمة فوق PRAGMA user_version — رقم واحد لكل ترحيل، بلا
   تكرار وبلا فراغات. هذا هو الميكانيزم الذي يحسم تصادم v8 بين
   بصمات التجارة/دايركت/درع المؤسسة: أي PR يضيف ترحيلًا برقم مكرر
   أو متخطًى يفشل هنا قبل المراجعة، والفراغ يعني ترحيلًا ضائعًا
   على قاعدة قديمة — كلاهما فساد صامت في قاعدة بيانات التشغيل.
   فحص نصي متعمد: المصفوفة غير مُصدَّرة، والنص هو مصدر الحقيقة
   الذي يقرأه المطوّر والمراجع معًا.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");

const SRC = fs.readFileSync(path.join(__dirname, "..", "db.js"), "utf8");

// استخراج أرقام الهجرات من نص المصفوفة: من تعريفها حتى أول `];` مستقلة
function extractMigrationVersions() {
  const start = SRC.indexOf("const MIGRATIONS = [");
  assert.ok(start > -1, "MIGRATIONS غير موجودة في db.js");
  const end = SRC.indexOf("\n];", start);
  assert.ok(end > start, "نهاية مصفوفة MIGRATIONS غير موجودة");
  const body = SRC.slice(start, end);
  return [...body.matchAll(/v:\s*(\d+)/g)].map((m) => Number(m[1]));
}

test("الهجرات: أرقام متسلسلة بلا تكرار وبلا فراغات (حارس ADR-011 ضد تصادم v8)", () => {
  const vs = extractMigrationVersions();
  assert.ok(vs.length >= 7, `عدد الهجرات ${vs.length} أقل من المتوقع`);
  const sorted = [...vs].sort((a, b) => a - b);
  assert.deepStrictEqual(sorted, vs, "أرقام غير مرتبة ظهورًا في المصفوفة");
  const dup = vs.find((v, idx) => vs.indexOf(v) !== idx);
  assert.strictEqual(dup, undefined, `رقم مكرر في الهجرات: ${dup}`);
  for (let i = 1; i < vs.length; i++) {
    assert.strictEqual(vs[i], vs[i - 1] + 1, `فراغ بين v${vs[i - 1]} وv${vs[i]} — ترحيل مفقود`);
  }
});

test("الهجرات: الرقم التالي المتاح يطابق سجل الحجز في ADR-011", () => {
  const vs = extractMigrationVersions();
  const top = Math.max(...vs);
  const next = top + 1;
  // سجل ADR-011 (محدث بموجة W7 2026-12-23): v10 استُهلك لتوحيد ALTERs التاريخية
  // المشتتة (KWAEN-7 — البند المؤجل ثلاث موجات) وفق آلية الـADR نفسها: السجل
  // (docs/adr/ADR-011) والحارس وصف سجل العيوب في نفس الـPR، والحجوزات انزاحت
  // محافظةً على ترتيب الدمج: ZATCA→v11، دايركت→v12، درع المؤسسة→v13. قبله كانت
  // v8 (فهارس DB-017) وv9 (فهارس ترقيم الرسائل) قد استُهلكا بالآلية ذاتها.
  const LEDGER = { 11: "التجارة/الفوترة (ZATCA)", 12: "دايركت", 13: "درع المؤسسة" };
  if (next <= 13) {
    assert.ok(LEDGER[next], `الرقم التالي v${next} غير محجوز في سجل ADR-011 — حدّث ADR-011 وهذا الحارس معًا`);
  }
});
