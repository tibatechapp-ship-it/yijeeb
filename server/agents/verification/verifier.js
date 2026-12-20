"use strict";
/* المدقق المستقل (IndependentVerifier) — ثقة مبنية على أدلة، لا على «success=true».
   يحكم على الأدلة التي ينتجها probe لكل أداة: لقطات، قراءات عكسية من المخزن،
   إيصالات، وبصمات هوية المستندات. أي دليل فاشل = رفض النتيجة كاملة.
   (نقل حرفي لعقود wakil verification/verifier.py — فرع document_identity مضمّن)

   YJ4-001 (مراجعة KWAEN-4 2026-12-20): قائمة أنواع أدلة مغلقة — أي نوع خارج
   الأربعة الموثقة في models.js يُرفض دائمًا؛ كان يُقبل كتحقق صالح فتمرّ أداة
   تنتج دليلًا وهميًا مجهول النوع بلا أي إثبات حقيقي.
   YJ4-002: عقد الأداة يُلزَم فعليًا — required_evidence في العقد يعلن الأدلة
   الواجبة لكل أداة، ويفحصها هنا بالحمولة؛ كان المعامل مُهمَلًا كليًا. */
const { VerificationVerdict } = require("../core/models");

/* الأنواع المغلقة المطابقة لوثيقة models.js — إضافة نوع جديد تعني تحديث الاثنين معًا */
const KNOWN_EVIDENCE_KINDS = Object.freeze(["snapshot", "readback", "receipt", "document_identity"]);

class IndependentVerifier {
  verify(action, result, evidence, contract) {
    const checks = [];
    const reasons = [];

    if (!result || !result.success) {
      const err = (result && result.error) || "نتيجة غير معروفة";
      return VerificationVerdict({ valid: false, checks, reasons: ["فشل التنفيذ: " + err], status: "failed" });
    }

    if (!evidence || !evidence.length) {
      reasons.push("لا توجد أدلة مستقلة على التنفيذ");
    }

    // أعلى عدد سجلات صالح لكل نوع — يستعمله فحص min_rows في متطلبات العقد
    const rowsByKind = new Map();

    for (const art of evidence || []) {
      if (!art || typeof art !== "object" || typeof art.kind !== "string") {
        reasons.push("دليل مشوّه بلا نوع صالح — رفض");
        continue;
      }
      const desc = (typeof art.description === "string" && art.description.trim())
        ? art.description : "دليل بلا وصف";

      // YJ4-001: نوع مجهول = ليس دليلًا — رفض دائمًا (كان يُدفع كتحقق صالح)
      if (!KNOWN_EVIDENCE_KINDS.includes(art.kind)) {
        reasons.push("دليل مجهول النوع («" + String(art.kind).slice(0, 60) + "») لا يُقبل كتحقق: " + desc);
        continue;
      }

      if (art.kind === "snapshot") {
        const rowCount = art.payload ? art.payload.row_count : undefined;
        // اللقطة بلا عدد سجلات رقمي صالح لا تثبت شيئًا (كانت تقبل row_count مفقودًا)
        if (typeof rowCount !== "number" || !Number.isFinite(rowCount) || rowCount < 0) {
          reasons.push("لقطة بلا عدد سجلات صالح: " + desc);
        } else {
          checks.push(desc + " (" + rowCount + " سجل)");
          rowsByKind.set("snapshot", Math.max(rowsByKind.get("snapshot") ?? 0, rowCount));
        }
      } else if (art.kind === "readback") {
        if (art.payload && art.payload.found === true) checks.push(desc);
        else reasons.push(desc);
      } else if (art.kind === "document_identity") {
        if (art.payload && art.payload.match === true) checks.push("هوية المستند مطابقة: " + desc);
        else reasons.push("هوية المستند غير مطابقة: " + desc);
      } else if (art.kind === "receipt") {
        // إيصال العملية: يُقبل إن لم يعلن فشلًا — حمولة found:false تعني أن فحص
        // الإيصال نفسه أخفق، وكانت تُقبل قبل ذلك كتحقق صالح
        if (art.payload && art.payload.found === false) reasons.push("إيصال مرفوض: " + desc);
        else checks.push(desc);
      }
    }

    // YJ4-002: متطلبات الأدلة من العقد — أداة تعلن document_identity لا تمرّ
    // بإيصال وحده؛ الصيغة: ["readback", ...] أو [{kind:"snapshot", min_rows: 1}, ...]
    const required = contract && Array.isArray(contract.required_evidence) ? contract.required_evidence : null;
    if (required) {
      // نتتبع الأدلة الصالحة لكل نوع — نفس قواعد الحكم أعلاه حرفيًا
      const have = new Map();
      for (const art of evidence || []) {
        if (!art || typeof art.kind !== "string" || !KNOWN_EVIDENCE_KINDS.includes(art.kind)) continue;
        let ok = false, rows = 0;
        if (art.kind === "snapshot") {
          const rc = art.payload ? art.payload.row_count : undefined;
          ok = typeof rc === "number" && Number.isFinite(rc) && rc >= 0; rows = ok ? rc : 0;
        } else if (art.kind === "readback") ok = !!(art.payload && art.payload.found === true);
        else if (art.kind === "document_identity") ok = !!(art.payload && art.payload.match === true);
        else ok = !(art.payload && art.payload.found === false); // receipt
        if (ok) {
          have.set(art.kind, (have.get(art.kind) || 0) + 1);
          if (art.kind === "snapshot") rowsByKind.set("snapshot", Math.max(rowsByKind.get("snapshot") ?? 0, rows));
        }
      }
      for (const req of required) {
        const kind = typeof req === "string" ? req : (req && req.kind);
        const minRows = (req && typeof req === "object") ? req.min_rows : null;
        if (!KNOWN_EVIDENCE_KINDS.includes(kind)) {
          reasons.push("عقد الأداة يتطلب نوع دليل غير معروف («" + kind + "») — عقد تالف");
          continue;
        }
        if (!(have.get(kind) > 0)) {
          reasons.push("العقد يتطلب دليل «" + kind + "» صالحًا ولم يُقدَّم");
        } else if (minRows != null && (rowsByKind.get(kind) ?? 0) < minRows) {
          reasons.push("العقد يتطلب ≥ " + minRows + " سجلًا في دليل «" + kind + "» والقادم أقل");
        }
      }
    }

    const valid = reasons.length === 0 && checks.length > 0;
    return VerificationVerdict({ valid, checks, reasons, status: valid ? "verified" : "failed" });
  }
}

module.exports = { IndependentVerifier, KNOWN_EVIDENCE_KINDS };
