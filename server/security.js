const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const scaling = require("./scaling"); // ADR-010 ت1/ت2: التوسع الأفقي الاختياري خلف REDIS_URL

// G-1: أصول Google Identity Services تُسمح فقط عند ضبط GOOGLE_CLIENT_ID —
// بلا جوجل تبقى CSP كما هي حصيبة تمامًا (لا سكربتات خارجية إطلاقًا)
const GSI_ORIGIN = process.env.GOOGLE_CLIENT_ID ? "https://accounts.google.com" : null;

const helmetHardening = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      // إصلاح M-04: بلا 'unsafe-inline' في السكربتات — index.html لا يحتوي أي سكربت مضمن
      // G-1: سكربت GIS الوحيد المسموح خارجيًا عند تفعيل الدخول عبر جوجل
      scriptSrc: GSI_ORIGIN ? ["'self'", GSI_ORIGIN] : ["'self'"],
      // مراجعة 2026-12: الخطوط محلية بالكامل (app/fonts) — أُزيلت fonts.googleapis/gstatic
      // من CSP كلها؛ لم يعد هناك أي طلب خطوط لطرف ثالث (تسريب IP/UA/Referer كان يخالف «صفر بيانات وصفية»)
      // W5-ب: styleSrc بلا 'unsafe-inline' في الوضع الذاتي — index.html صار بلا سمات style
      // مضمنة ولا <style> محقونة (كود العميل يعدل عبر CSSOM el.style.* فقط المسموح)،
      // وتبقى عند تفعيل الدخول عبر جوجل لأن أنماط GIS المُحقنة تحتاجها
      styleSrc: GSI_ORIGIN ? ["'self'", "'unsafe-inline'"] : ["'self'"],
      styleSrcElem: GSI_ORIGIN ? ["'self'", "'unsafe-inline'"] : ["'self'"],
      fontSrc: ["'self'"],
      imgSrc: ["'self'", "blob:", "data:"],
      mediaSrc: ["'self'", "blob:"],
      // إصلاح N-08 (مراجعة v2.0): قصر connectSrc على الأصل نفسه — كان ws:/wss: لأي مضيف
      connectSrc: GSI_ORIGIN ? ["'self'", GSI_ORIGIN] : ["'self'"],
      // G-1: إطار اختيار One Tap/Tap لا يُفتح إلا عند التفعيل
      ...(GSI_ORIGIN ? { frameSrc: ["'self'", GSI_ORIGIN] } : {}),
      objectSrc: ["'none'"],
      // F7-ت22: 'self' بدل 'none' — إطارات التطبيقات المصغرة نفس الأصل تُسمح،
      // والتأطير من أي أصل خارجي يبقى محجوبًا (مكافح اختطاف النقر محفوظ)
      frameAncestors: ["'self'"],
      // المرحلة 2 (تقييم) — تعطيل صريح لترقية http→https (قيد LAN موثق):
      // helmet يضيف upgrade-insecure-requests افتراضيًا فكان يكسر تحميل الأصول
      // على IP محلي بلا TLS. النشر العام عبر https يبقى محفوظًا (HSTS للإنتاج).
      upgradeInsecureRequests: null,
      // تحصين إضافي: قصر إرسال النماذج والعناوين الأساسية على الأصل نفسه
      formAction: ["'self'"],
      baseUri: ["'self'"],
    },
  },
  crossOriginEmbedderPolicy: false,
  crossOriginResourcePolicy: { policy: "same-origin" },
  // جولة 2026-12 (R2-ث8): عزل إضافي معياري — COOP يعزل نافذة التطبيق.
  // ملاحظة: helmet v8 أزالت خيار permissionsPolicy نهائيًا — الترويسة تُضبط يدويًا
  // في غلاف securityHeaders أسفل
  crossOriginOpenerPolicy: { policy: "same-origin" },
  referrerPolicy: { policy: "no-referrer" },
  hsts: process.env.NODE_ENV === "production"
    ? { maxAge: 31536000, includeSubDomains: true, preload: true }
    : false,
});

// جولة 2026-12 (R2-ث8): ترويسة Permissions-Policy يدوية — الكاميرا/المايك/التقاط
// الشاشة للأصل نفسه حصرًا (مطلوبة للمكالمات) والجغرافيا ممنوعة
const PERMISSIONS_POLICY_VALUE = "camera=(self), microphone=(self), display-capture=(self), geolocation=()";
const securityHeaders = (req, res, next) => {
  res.setHeader("Permissions-Policy", PERMISSIONS_POLICY_VALUE);
  helmetHardening(req, res, next);
};

// ADR-010 ت2: مخزن مشترك خلف REDIS_URL — بغيابه undefined فتبقى الذاكرة الافتراضية
// (سلوك النسخة الواحدة حرفيًا)، وبحضوره تُشارك العدّادات عبر النسخ وتنجو من إعادة النشر.
// فشل Redis بعد التفعيل فشل مغلق مقصود: رفض الطلب بدل تمريره بلا عدّ.
const limiter = (opts, prefix) => {
  const store = scaling.makeLimiterStore(prefix);
  return rateLimit({ ...opts, ...(store ? { store } : {}) });
};

const authLimiter = limiter({
  windowMs: 15 * 60 * 1000, max: 20,
  message: { error: "too many attempts" },
  standardHeaders: true, legacyHeaders: false,
}, "auth");

const apiLimiter = limiter({
  windowMs: 60 * 1000,
  // 300/د لكل IP: التدقيق الحي أظهر أن 120 يضرب الجلسات المشروعة متعددة الأجهزة
  // بعد X3DH (bundle لكل فتح DM + رفع دفعة + أغلفة) — والسقف يبقى 5 طلبات/ثانية
  // لكل IP فيسحق الأتمتة العنيفة كما كانت (درس CI 2026-12-17)
  max: 300,
  message: { error: "rate limit" },
  standardHeaders: true, legacyHeaders: false,
}, "api");

const uploadLimiter = limiter({
  windowMs: 60 * 1000, max: 20,
  message: { error: "upload rate limit" },
  standardHeaders: true, legacyHeaders: false,
}, "upload");

// YJ-11 (ADR-008): حد مخصص لتحديث الجلسة — المسار الأكثر تكرارًا (كل ≈10 دقائق لكل جهاز
// نشط). حد الدخول الصارم يضرب الأجهزة المشروعة خلف IP مشترك؛ الرمز يدوّر مرة واحدة
// والإساءة تُكشف بالدوران (كشف إعادة الاستخدام) لا بالعدّ. 600/15د لكل IP.
const refreshLimiter = limiter({
  windowMs: 15 * 60 * 1000, max: 600,
  message: { error: "rate limit" },
  standardHeaders: true, legacyHeaders: false,
}, "refresh");

// KWAEN-4 (BK-008): /api/prekeys/bundle استهلاك OPK الطرف الآخر بجانب GET — بلا حد
// مخصص كان يستنزاف ذخيرة OPK (سقف 80) حتى تستنزاف جلسات X3DH الجديدة مع الضحية.
// 120/د لكل IP: أعلى بكثير من أي استخدام مشروع (فتح DM + مزامنة أجهزة) وأشد من
// apiLimiter العام (300/د) على نقطة الاستهلاك بالذات.
const bundleLimiter = rateLimit({
  windowMs: 60 * 1000, max: 120,
  message: { error: "rate limit" },
  standardHeaders: true, legacyHeaders: false,
});

function requireJson(req, res, next) {
  if (["POST", "PUT", "PATCH"].includes(req.method) &&
      !req.is("application/json") &&
      !req.is("application/octet-stream")) {
    return res.status(415).json({ error: "unsupported media type" });
  }
  next();
}

function errorHandler(err, req, res, next) {
  // المرحلة 3-ت7: سجل أخطاء JSON منظّم مع معرف الطلب — قابل للفهرسة والربط بتتبع الطلب
  console.error(JSON.stringify({ t: new Date().toISOString(), lvl: "error", req: req.id || "-", m: req.method, p: req.path, err: err.message }));
  if (res.headersSent) return next(err);
  res.status(err.status || 500).json({
    error: process.env.NODE_ENV === "production" ? "server error" : err.message,
  });
}

/* جولة 2026-12 (RV-ع1/ع2): تدقيق أنواع الحمولة السلكية قبل لمس قاعدة البيانات.
   إطار socket بأنواع غريبة (كائن JSON في ciphertext مثلًا) كان يصل node:sqlite
   فيرمي استثناءً متزامنًا يُسقط العملية كلها (بلا شبكة uncaughtException).
   العميل يرسل النوع الخارجي "text" دائمًا (صفر ميتاداتا) — القائمة تحفظ
   text/file/voice للأثر التاريخي فقط، وكل شيء آخر يُرفض مبكرًا بصمت. */
const WIRE_TYPES = new Set(["text", "file", "voice"]);
const WIRE_CIPHER_MAX = 600000; // أعلى من أكبر دلو حشو (16K) بهامش مغلفات الأجهزة، وأدنى من حد الإطار 1MB

function validMessageWire(p) {
  if (!p || typeof p !== "object" || Array.isArray(p)) return false;
  const ct = p.ciphertext, iv = p.iv;
  if (typeof ct !== "string" || !ct || ct.length > WIRE_CIPHER_MAX) return false;
  if (typeof iv !== "string" || !iv) return false;
  const t = p.type === undefined ? "text" : p.type;
  if (typeof t !== "string" || !WIRE_TYPES.has(t)) return false;
  if (p.tk !== undefined && (typeof p.tk !== "string" || !p.tk || p.tk.length > 64)) return false;
  // جولة المراجعة 2026-12-17: attachmentId كان يفلت من تدقيق الأنواع — كائن JSON فيه
  // يصل stmts.getAttachment.get() فيرمي node:sqlite TypeError (استثناء غير ملتقط في
  // معالج المقابس). الشكل الوحيد المولَّد خادميًا: hex-32 (تحصين H2 نفسه).
  if (p.attachmentId != null && (typeof p.attachmentId !== "string" || !/^[a-f0-9]{32}$/.test(p.attachmentId))) return false;
  return true;
}

module.exports = { securityHeaders, authLimiter, apiLimiter, uploadLimiter, refreshLimiter, bundleLimiter, requireJson, errorHandler, validMessageWire, WIRE_CIPHER_MAX };
