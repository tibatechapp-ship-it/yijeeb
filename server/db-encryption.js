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
// W3 (مراجعة Gemini 2026-12-21): enc4 تربط القيمة بسياقها (جدول:عمود[:مفتاح صف])
// عبر AAD — نقل قيمة مشفرة بين عمودين/جدولين/مستخدمين مختلفين يكسر البصمة فورًا
// بدل أن يُفك بصمت. enc1 يبقى مقروءًا (توافق خلفي) ولا يُكتب جديدًا إلا بلا سياق.
const PREFIX_V4 = "enc4:";
const DEFAULT_ITERATIONS = 600000;
const MARKER_PLAINTEXT = "yijeeb-db-encryption-check-v1";
// W3: وضع صارم اختياري — يرفض أي قيمة نصية غير مشفرة تمر عبر فك الأعمدة الحساسة
// («تراجع صامت» لنص صريح عند كتابة استعلام غير مغلف). يُفعّل بعد إكمال إعادة
// التشفير: REQUIRE_ENCRYPTED_DB=1. القراءة ديناميكية من البيئة — عزل الاختبارات
// التي تعقد عقد التوافق غير الصارم داخل العملية نفسها ممكن بمسح المتغير.
function strictMode() { return process.env.REQUIRE_ENCRYPTED_DB === "1"; }

function colAAD(context) {
  return Buffer.from("yijeeb-col:" + String(context), "utf8");
}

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

/** شفّر قيمة نصية — مع سياق يُكتب enc4 مربوطًا بالـAAD، وبلا سياق enc1 للتوافق */
function encryptValue(key, plaintext, context) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key, iv);
  const hasCtx = typeof context === "string" && context.length > 0;
  if (hasCtx) c.setAAD(colAAD(context));
  const ct = Buffer.concat([c.update(String(plaintext), "utf8"), c.final()]);
  return (hasCtx ? PREFIX_V4 : PREFIX)
    + iv.toString("base64url") + ":"
    + ct.toString("base64url") + ":"
    + c.getAuthTag().toString("base64url");
}

/** فك قيمة enc1:/enc4: — enc4 بلا سياق المستدعي يُرفض؛ بلا بادئة تعاد كما هي
    (توافق مع الصفوف القديمة) ما لم يُفعّل الوضع الصارم REQUIRE_ENCRYPTED_DB=1 */
function decryptValue(key, stored, context) {
  if (typeof stored !== "string") return stored;
  const isV4 = stored.startsWith(PREFIX_V4);
  const isV1 = stored.startsWith(PREFIX);
  if (!isV4 && !isV1) {
    if (strictMode()) throw new Error("قيمة غير مشفرة في الوضع الصارم (REQUIRE_ENCRYPTED_DB=1) — استعلام غير مغلف؟");
    return stored;
  }
  if (isV4 && !(typeof context === "string" && context.length > 0)) {
    throw new Error("قيمة enc4 مربوطة بسياق — فك بلا سياق المستدعي مرفوض");
  }
  const parts = stored.split(":");
  if (parts.length !== 4) throw new Error("قيمة مشفرة تالفة");
  try {
    // درس CI 2026-12-16: بلا authTagLength يقبَل tag مقصوص — 15 بايت تطابق بادئة
    // البصمة الحقيقية فيُمرّ العبث! تثبيت 16 يرفض أي tag أقصر فورًا
    const d = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(parts[1], "base64url"), { authTagLength: 16 });
    d.setAuthTag(Buffer.from(parts[3], "base64url"));
    // enc4: AAD = سياق المستدعي — نقل القيمة بين عمود/جدول/مستخدم آخر يكسر البصمة
    if (isV4) d.setAAD(colAAD(context));
    return Buffer.concat([d.update(Buffer.from(parts[2], "base64url")), d.final()]).toString("utf8");
  } catch {
    throw new Error("تعذر فك التشفير — المفتاح أو السياق لا يطابق القيمة (قيمة معدّلة/منقولة أو كلمة مرور خاطئة)");
  }
}

/** هل القيمة مخزنة مشفرة؟ (للترحيل: نعيد تشفير ما لم يُشفّر بعد) */
function isEncrypted(stored) {
  return typeof stored === "string" && (stored.startsWith(PREFIX) || stored.startsWith(PREFIX_V4));
}

/** غلاف حقول: enc(v, ctx)/dec(v, ctx) — السياق يربط enc4 بالـAAD؛
    يعمل كمرور مباشر عندما يكون المفتاح null (وضع غير مشفر) */
function makeFieldCipher(key) {
  if (!key) {
    return { enc: (v) => v, dec: (v) => v, enabled: false };
  }
  return {
    enabled: true,
    enc: (v, ctx) => (v == null ? v : encryptValue(key, v, ctx)),
    dec: (v, ctx) => (v == null ? v : decryptValue(key, v, ctx)),
  };
}

/** وضع غير مشفر — مرور مباشر (اختبارات/تطوير) */
const passthrough = makeFieldCipher(null);

// درس المراجعة 2026-12-16: ملفات كاملة على الخادم (صادرات الوكلاء والمستندات) —
// AES-256-GCM فوق الملف كله بصيغة enc2:<iv>:<ct>:<tag>؛ الملف بلا بادئة يُعاد كما
// هو (توافق مع ملفات مكتوبة قبل التفعيل — يُعاد تشفيرها في الكتابة القادمة).
const FILE_PREFIX = "enc2:";

// الجولة البحثية (درس AWS Encryption SDK — ربط السياق بـAAD): صيغة enc3 تربط
// اسم الملف بالبصمة — نسخ ملف مشفر تحت اسم آخر يُرفض فكّه فورًا، فلا إعادة
// وسام ولا تبديل هوية تشفيريًا. enc2 يبقى مقروءًا (توافق خلفي) ولا يُكتب جديدًا.
const FILE_PREFIX_V3 = "enc3:";

function fileAAD(name) {
  return Buffer.from("yijeeb-file:" + String(name), "utf8");
}

function encryptBuffer(key, buf, name) {
  if (!key) return buf;
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key, iv);
  if (typeof name === "string" && name) c.setAAD(fileAAD(name));
  const ct = Buffer.concat([c.update(buf), c.final()]);
  const prefix = (typeof name === "string" && name) ? FILE_PREFIX_V3 : FILE_PREFIX;
  const head = (typeof name === "string" && name)
    ? Buffer.from(name, "utf8").toString("base64url") + ":" : "";
  return Buffer.concat([
    Buffer.from(prefix, "utf8"),
    Buffer.from(head + iv.toString("base64url") + ":" + ct.toString("base64url") + ":" + c.getAuthTag().toString("base64url"), "utf8"),
  ]);
}

function decryptBuffer(key, stored, name) {
  const buf = Buffer.isBuffer(stored) ? stored : Buffer.from(stored);
  const head = buf.subarray(0, 5).toString("utf8");
  const isV2 = head.startsWith(FILE_PREFIX);
  const isV3 = head.startsWith(FILE_PREFIX_V3);
  if (!isV2 && !isV3) return buf;
  const body = buf.subarray(isV3 ? 5 : 5).toString("utf8");
  const parts = body.split(":");
  if (isV3 && parts.length !== 4) throw new Error("ملف مشفر تالف");
  if (isV2 && parts.length !== 3) throw new Error("ملف مشفر تالف");
  // enc3 بلا اسم المستدعي يُرفض — ملف مربوط بسياق لا يُفك بلا سياقه
  if (isV3 && !(typeof name === "string" && name)) throw new Error("ملف مربوط بسياق مفقود");
  const storedName = isV3 ? Buffer.from(parts[0], "base64url").toString("utf8") : null;
  const ivPart = isV3 ? parts[1] : parts[0];
  const ctPart = isV3 ? parts[2] : parts[1];
  const tagPart = isV3 ? parts[3] : parts[2];
  // enc3: الوسام المُعلن في الترويسة يجب أن يطابق سياق المستدعي — الترويسة خارج
  // البصمة فتلاعبها معلن؛ AAD مشتق من اسم المستدعي حصرًا لا من الترويسة القابلة للتحرير
  if (isV3 && storedName !== name) throw new Error("إعادة وسام مرفوضة — الملف مربوط بسياق آخر");
  // تثبيت طول البصمة 16 — يرفض tag مقصوصًا (كان يمر إذا طابق بادئة الحقيقي)
  const d = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivPart, "base64url"), { authTagLength: 16 });
  d.setAuthTag(Buffer.from(tagPart, "base64url"));
  // enc3: AAD = سياق المستدعي — أي خلط ملفين يكسر البصمة ويرمي
  if (isV3) d.setAAD(fileAAD(name));
  return Buffer.concat([d.update(Buffer.from(ctPart, "base64url")), d.final()]);
}

function newSaltB64() { return crypto.randomBytes(16).toString("base64"); }

module.exports = {
  PREFIX, PREFIX_V4, DEFAULT_ITERATIONS, MARKER_PLAINTEXT, FILE_PREFIX,
  deriveKey, encryptValue, decryptValue, isEncrypted,
  makeFieldCipher, passthrough, newSaltB64,
  encryptBuffer, decryptBuffer,
};
