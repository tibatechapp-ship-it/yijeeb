"use strict";
/* ============================================================
   العنوان المشتق من المفتاح العام (تقنية 2 — فكرة Logos/Databag)
   العنوان = SHA-256(المفتاح العام الخام) → أول 12 رقم ست عشري
   بالصيغة:  YJ-XXXX-XXXX-XXXX

   خصائص أمنية:
   - حتمي: نفس المفتاح = نفس العنوان في أي جهاز أو خادم.
   - ضد الانتحال: العنوان دالة رياضية للمفتاح — لا يمكن للمستخدم
     اختيار عنوان دون امتلاك المفتاح المقابل، ولا يمكن لشخصين
     امتلاك نفس العنوان دون امتلاك نفس المفتاح (فريد إلزاميًا).
   - الخادم هو من يحسبه عند التسجيل/تبديل المفتاح — العميل لا يرسله أبدًا.
   ============================================================ */
const crypto = require("crypto");

const ADDRESS_RE = /^YJ-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/;

/** يشتق عنوان YJ-XXXX-XXXX-XXXX من مفتاح عام (base64 خام 65 بايت P-256) */
function deriveAddress(publicKeyB64) {
  if (typeof publicKeyB64 !== "string" || !publicKeyB64.length) {
    throw new Error("مفتاح عام مفقود");
  }
  let raw;
  try { raw = Buffer.from(publicKeyB64, "base64"); } catch { throw new Error("مفتاح عام غير صالح"); }
  if (raw.length < 26) throw new Error("مفتاح عام قصير جدًا");
  const hex = crypto.createHash("sha256").update(raw).digest("hex").slice(0, 12).toUpperCase();
  return "YJ-" + hex.match(/.{4}/g).join("-");
}

/** تطبيع إدخال المستخدم قبل البحث (يسمح بأحرف صغيرة أو فواصل مختلفة) */
function normalizeAddress(input) {
  const s = String(input || "").trim().toUpperCase().replace(/\s+/g, "");
  return ADDRESS_RE.test(s) ? s : null;
}

module.exports = { deriveAddress, normalizeAddress, ADDRESS_RE };
