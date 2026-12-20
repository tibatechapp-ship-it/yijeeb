"use strict";
/* ============================================================
   KWAEN-4 (YJ4-001/YJ4-002 — مراجعة 2026-12-20): عقود المدقق الصارم.
   كان المدقق يقبل أي نوع دليل مجهول كـ«تحقق صالح» (فرع else يدفع
   checks) ويقبل إيصالًا بفشل معلن، وكان required_evidence في العقد
   مُهمَلًا كليًا. هذه الاختبارات تثبت السلوك الجديد fail-closed —
   ملف الاختبار المفقود من الفرع fix/verified-kwaen4-audit-wave
   (package.json أشار إليه ولم يكن موجودًا ومرّ CI صمتًا).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert/strict");
const { IndependentVerifier, KNOWN_EVIDENCE_KINDS } = require("../agents/verification/verifier");
const { EvidenceArtifact } = require("../agents/core/models");

const verifier = new IndependentVerifier();
const action = { tool: "test.tool", args: {}, summary: "اختبار" };
const result = { success: true, data: {} };

test("YJ4-001: قائمة أنواع الأدلة مغلقة ومطابقة للوثيقة", () => {
  assert.deepEqual([...KNOWN_EVIDENCE_KINDS].sort(),
    ["document_identity", "readback", "receipt", "snapshot"].sort());
});

test("YJ4-001: نوع دليل مجهول يُرفض دائمًا — لا check مجاني", () => {
  const v = verifier.verify(action, result,
    [EvidenceArtifact("totally_fake_kind", "دليل مختلق", { x: 1 })], null);
  assert.equal(v.valid, false, "كان يُقبل كتحقق صالح قبل الإصلاح");
  assert.ok(v.reasons.some((r) => r.includes("مجهول")));
  assert.equal(v.checks.length, 0);
});

test("YJ4-001: دليل مشوّه بلا نوع صالح يُرفض", () => {
  const v = verifier.verify(action, result, [null, { kind: 42, description: "نوع رقمي" }], null);
  assert.equal(v.valid, false);
});

test("YJ4-001: لقطة بلا عدد سجلات رقمي صالح لا تثبت شيئًا", () => {
  const v1 = verifier.verify(action, result,
    [EvidenceArtifact("snapshot", "لقطة بلا payload", null)], null);
  assert.equal(v1.valid, false);
  const v2 = verifier.verify(action, result,
    [EvidenceArtifact("snapshot", "لقطة بعدد نصي", { row_count: "كثيرة" })], null);
  assert.equal(v2.valid, false);
});

test("YJ4-001: إيصال بفشل معلن (found:false) يُرفض — كان يُقبل قبل الإصلاح", () => {
  const v = verifier.verify(action, result,
    [EvidenceArtifact("receipt", "فحص الإيصال أخفق", { found: false })], null);
  assert.equal(v.valid, false);
});

test("YJ4-001: readback السالب يرفض والسالب ضمن مجموعة لا ينقذها", () => {
  const v = verifier.verify(action, result, [
    EvidenceArtifact("readback", "لم يُوجد", { found: false }),
    EvidenceArtifact("receipt", "إيصال سالم", {}),
  ], null);
  assert.equal(v.valid, false);
});

test("YJ4-001: الأنواع الأربعة الصحيحة تُقبل بشروطها", () => {
  const v = verifier.verify(action, result, [
    EvidenceArtifact("snapshot", "لقطة", { row_count: 3 }),
    EvidenceArtifact("readback", "قراءة عكسية", { found: true }),
    EvidenceArtifact("document_identity", "هوية", { match: true }),
    EvidenceArtifact("receipt", "إيصال", {}),
  ], null);
  assert.equal(v.valid, true);
  assert.equal(v.checks.length, 4);
});

test("YJ4-002: العقد يتطلب readback والقادم receipt فقط → رفض", () => {
  const contract = { name: "x", required_evidence: [{ kind: "readback" }] };
  const v = verifier.verify(action, result,
    [EvidenceArtifact("receipt", "إيصال فقط", {})], contract);
  assert.equal(v.valid, false);
  assert.ok(v.reasons.some((r) => r.includes("readback")));
});

test("YJ4-002: العقد يُلبّى → verified", () => {
  const contract = { name: "x", required_evidence: ["readback"] };
  const v = verifier.verify(action, result,
    [EvidenceArtifact("readback", "قراءة عكسية", { found: true })], contract);
  assert.equal(v.valid, true);
});

test("YJ4-002: min_rows — لقطة أقل من المطلوب تُرفض والمطابقة تمر", () => {
  const contract = { name: "x", required_evidence: [{ kind: "snapshot", min_rows: 5 }] };
  const vLow = verifier.verify(action, result,
    [EvidenceArtifact("snapshot", "لقطة", { row_count: 2 })], contract);
  assert.equal(vLow.valid, false);
  const vOk = verifier.verify(action, result,
    [EvidenceArtifact("snapshot", "لقطة", { row_count: 6 })], contract);
  assert.equal(vOk.valid, true);
});

test("YJ4-002: عقد يتطلب نوعًا غير معروف = عقد تالف → رفض صريح", () => {
  const contract = { name: "x", required_evidence: [{ kind: "selfie" }] };
  const v = verifier.verify(action, result,
    [EvidenceArtifact("receipt", "إيصال", {})], contract);
  assert.equal(v.valid, false);
  assert.ok(v.reasons.some((r) => r.includes("عقد")));
});
