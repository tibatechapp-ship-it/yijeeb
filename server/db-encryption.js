"use strict";
/* ============================================================
   تشفير قاعدة البيانات أثناء السكون (encryption-at-rest)
   الفكرة المستلهمة من SQLCipher كما في SimpleX Chat وConversations:
   ملف قاعدة البيانات يجب ألا يكون مقروءًا دون كلمة مرور.

   القيد التقني: SQLCipher وحدة أصلية (native) غير متوفرة مع node:sqlite،
   وbetter-sqlite3 القياسي لا يتضمن SQLCipher. لذلك نحقق الهدف الأمني نفسه
   بتشفير كل الأعمدة الحساسة على مستوى التطبيق:
     AES-256-GCM + مفتاح مشتق من كلمة المرور عبر PBKDF2-SHA256 (600,000 دورة)
   بأسلوب شفاف: الكتابة تُشفّر دائمًا، والقراءة تفك تلقائيًا وتقبل الصفوف
   النصية القديمة (توافق خلفي) — بادئة «enc1:» تميز القيم المشفرة.

   صيغة القيمة المخزنة:  enc1:<iv-b64url>:<ct-b64url>:<tag-b64url>
   علامة التحقق (enc_marker): قيمة معلومة تُشفّر عند التفعيل، وعند الفتح
   يُعاد فكها للتأكد من صحة كلمة المرور قبل أي عملية — كلمة مرور خاطئة
   = رفض فتح قاعدة البيانات برسالة واضحة.
   ============================================================ */
const crypto = require("crypto");

const PREFIX = "enc1:";
const DEFAULT_ITERATIONS = 600000;
const MARKER_PLAINTEXT = "yijeeb-db-encryption-check-v1";

/** اشتقاق مفتاح 256-بت من كلمة المرور — PBKDF2-SHA256 (مواصفة المهمة: 600k دورة) */
function deriveKey(password, saltB64, iterations = DEFAULT_ITERATIONS) {
  // جولة 2026-12 (R1-ث7): الحد الأدنى 8 — OWASP Password Storage: 600k دورة لا تعوّض
  // عبارة من 4-7 أحرف، وممارسة SQLCipher نفسها ترفض ما دون 8
  if (typeof password !== "string" || password.length < 8) {
    throw new Error("كلمة مرور قاعدة البيانات قصيرة (الحد الأدنى 8 أحرف)");
  }
  const salt = Buffer.from(String(saltB64), "base64");
  if (salt.length < 8) throw new Error("ملح تشفير قاعدة البيانات غير صالح");
  return crypto.pbkdf2Sync(password, salt, iterations, 32, "sha256");
}

/** شفّر قيمة نصية → enc1:iv:ct:tag */
function encryptValue(key, plaintext) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([c.update(String(plaintext), "utf8"), c.final()]);
  return PREFIX
    + iv.toString("base64url") + ":"
    + ct.toString("base64url") + ":"
    + c.getAuthTag().toString("base64url");
}

/** فك قيمة؛ القيم بلا بادئة enc1: تُعاد كما هي (توافق مع الصفوف القديمة) */
function decryptValue(key, stored) {
  if (typeof stored !== "string" || !stored.startsWith(PREFIX)) return stored;
  const parts = stored.split(":");
  if (parts.length !== 4) throw new Error("قيمة مشفرة تالفة");
  try {
    const d = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(parts[1], "base64url"));
    d.setAuthTag(Buffer.from(parts[3], "base64url"));
    return Buffer.concat([d.update(Buffer.from(parts[2], "base64url")), d.final()]).toString("utf8");
  } catch {
    throw new Error("تعذر فك التشفير — المفتاح لا يطابق القيمة (قيمة معدّلة أو كلمة مرور خاطئة)");
  }
}

/** هل القيمة مخزنة مشفرة؟ (للترحيل: نعيد تشفير ما لم يُشفّر بعد) */
function isEncrypted(stored) {
  return typeof stored === "string" && stored.startsWith(PREFIX);
}

/** غلاف حقول: enc/dec — يعمل كمرور مباشر عندما يكون المفتاح null (وضع غير مشفر) */
function makeFieldCipher(key) {
  if (!key) {
    return { enc: (v) => v, dec: (v) => v, enabled: false };
  }
  return {
    enabled: true,
    enc: (v) => (v == null ? v : encryptValue(key, v)),
    dec: (v) => (v == null ? v : decryptValue(key, v)),
  };
}

/** وضع غير مشفر — مرور مباشر (اختبارات/تطوير) */
const passthrough = makeFieldCipher(null);

function newSaltB64() { return crypto.randomBytes(16).toString("base64"); }

module.exports = {
  PREFIX, DEFAULT_ITERATIONS, MARKER_PLAINTEXT,
  deriveKey, encryptValue, decryptValue, isEncrypted,
  makeFieldCipher, passthrough, newSaltB64,
};
