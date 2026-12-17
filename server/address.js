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

// ===== تحقق المفتاح العام هو نقطة P-256 سليمة (درس التحقق المستقل 2026-12-17) =====
// كان الاكتفاء بطول ≥26 بايت: أي نص عشوائي يصير "هوية" لا يمكن لأي طرف اشتقاق
// ECDH معها. القاعدة الرياضية كاملة: نقطة غير مضغوطة 0x04‖X‖Y مع X,Y داخل الحقل
// و y² ≡ x³ − 3x + b (mod p) — بمقارنة BigInt بلا اعتماديات.
const P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFFn;
const P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604Bn;
function onCurveP256(xBuf, yBuf) {
  const x = BigInt("0x" + Buffer.from(xBuf).toString("hex"));
  const y = BigInt("0x" + Buffer.from(yBuf).toString("hex"));
  if (x <= 0n || x >= P256_P || y <= 0n || y >= P256_P) return false;
  const lhs = (y * y) % P256_P;
  const rhs = ((x * x % P256_P) * x + P256_P - 3n * x + P256_B) % P256_P;
  return lhs === rhs;
}
function isValidP256PublicKey(publicKeyB64) {
  if (typeof publicKeyB64 !== "string" || !publicKeyB64.length) return false;
  let raw;
  try { raw = Buffer.from(publicKeyB64, "base64"); } catch { return false; }
  // الشكل الوحيد الذي ينتجه العميل (WebCrypto exportKey "raw"): 65 بايت 0x04‖X‖Y
  if (raw.length === 65 && raw[0] === 0x04) return onCurveP256(raw.subarray(1, 33), raw.subarray(33, 65));
  // توافق قديم: SPKI DER — الشكل يُفك والمنحنى P-256 ويُستخرج النقطة للتحقق نفسه
  try {
    if (raw.length > 26 && raw[0] === 0x30) {
      const k = require("crypto").createPublicKey({ key: raw, format: "der", type: "spki" });
      if (k.asymmetricKeyType !== "ec") return false;
      const jwk = k.export({ format: "jwk" });
      if (jwk.crv !== "P-256") return false;
      return onCurveP256(Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url"));
    }
  } catch { return false; }
  return false;
}

// ===== X3DH (ADR-006): أدوات مفتاح التوقيع =====
// المفاتيح بالعميل تصدَّر raw (65 بايت 0x04‖X‖Y) — node:crypto يحتاج SPKI DER لبناء
// KeyObject: البادئة ثابتة معروفة لمنحنى P-256 (prime256v1) فنلحقها بالنقطة الخام.
const SPKI_P256_PREFIX = Buffer.from([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
]);
function rawP256KeyObject(publicKeyB64) {
  if (typeof publicKeyB64 !== "string" || !publicKeyB64.length) return null;
  let raw;
  try { raw = Buffer.from(publicKeyB64, "base64"); } catch { return null; }
  if (raw.length !== 65 || raw[0] !== 0x04) return null;
  if (!isValidP256PublicKey(publicKeyB64)) return null; // نقطة على المنحنى إلزاميًا
  try {
    return crypto.createPublicKey({ key: Buffer.concat([SPKI_P256_PREFIX, raw]), format: "der", type: "spki" });
  } catch { return null; }
}
// تحقق توقيع ECDSA P-256/SHA-256 بصيغة raw r‖s (ieee-p1363) — العميل WebCrypto ينتج raw
function verifyEcdsaP256Raw(signPubRawB64, sigB64, msgBuf) {
  const k = rawP256KeyObject(signPubRawB64);
  if (!k) return false;
  let sig;
  try { sig = Buffer.from(String(sigB64), "base64"); } catch { return false; }
  if (sig.length !== 64) return false; // raw r||s بالضبط
  try {
    return crypto.verify("sha256", msgBuf, { key: k, dsaEncoding: "ieee-p1363" }, sig);
  } catch { return false; }
}

module.exports = { deriveAddress, normalizeAddress, isValidP256PublicKey, rawP256KeyObject, verifyEcdsaP256Raw, ADDRESS_RE };
