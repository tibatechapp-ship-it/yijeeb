// Yijeeb N5 — تسميات المحادثات المحلية المشفرة (جديد / بانتظار التجهيز / تم التسليم)
// القاعدة المعمارية نفسها لبنود التجارة: تسميات قواعد محلية على الجهاز كما في التمييز
// والتجاهل (ت6) — تُخزَّن مشفرة على الجهاز (نمط rulesBlob: AES-GCM بمفتاح PBKDF2)،
// لا نوع خادمي جديد ولا نداء شبكة — الخادم لا يعلم بوجودها أصلًا (صفر ميتاداتا حتى في الأعمال).
// تصدير مزدوج: window في المتصفح، module.exports في Node (للاختبارات).
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijConvLabels = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  "use strict";

  // التسميات الثلاث وفق الخطة: جديد ← بانتظار التجهيز ← تم التسليم
  // (الثابتة الحرفية تُعرض بترتيبها، والقيم الغريبة ترفض لا تُسقط صامتة)
  const CONVO_LABELS = ["new", "prep", "done"];
  const LABEL_CAP = 200; // سقف المحادثات المسمّاة — لا نمو بلا حدود (نمط سقوف الرتشة والكتالوج)

  // درس fast-check (جولة 2026-12-16): "valueOf" in {} صحيح عبر سلسلة النموذج الأولي،
  // وout["__proto__"] = x يفسد الخريطة بدل أن يضيف مفتاحًا — لذلك كل الخرائط العاملة
  // بلا نموذج أولي، وفحص الملكية بـhasOwn حصرًا.
  const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  function plainCopy(o) {
    return Object.assign(Object.create(null), o && typeof o === "object" && !Array.isArray(o) ? o : {});
  }

  function isValidLabel(name) {
    // درس fast-check نفسه (تثبيت YJ-15): String({toString:""}) يرمي TypeError —
    // فالقبول مقصور على النص حصرًا، وكل ما عدا ذلك رفض صامت بلا تحويل إطلاقًا
    return typeof name === "string" && CONVO_LABELS.indexOf(name) >= 0;
  }

  // معرف المحادثة يطابق نصيًا كما في المرشحات — والأشكال الشاذة ترفض بلا رمي (درس RV-ع3).
  // درس fast-check (جولة 2026-12-16): String({toString:null}) يرمي TypeError —
  // فالتحويل مقصور على النص والرقم المحدود حصرًا، وكل ما عدا ذلك رفض صامت.
  function normConvId(convId) {
    if (typeof convId === "string") {
      return convId && convId !== "undefined" && convId !== "null" ? convId : null;
    }
    if (typeof convId === "number" && Number.isFinite(convId)) return String(convId);
    return null;
  }

  // وضع/تبديل/إزالة تسمية — خالص: يعيد خريطة جديدة بلا تلويث الأصل
  // label = null → إزالة (مسموحة دائمًا حتى عند السقف)، وقيمة غريبة ترفض
  function setLabel(labels, convId, label, now) {
    const out = plainCopy(labels);
    const key = normConvId(convId);
    if (!key) return { labels: out, set: false };
    const t = Number(now);
    if (!Number.isFinite(t)) return { labels: out, set: false };
    // إزالة — نية صريحة ولا ترفض أبدًا
    if (label == null || label === "none") {
      if (!hasOwn(out, key)) return { labels: out, set: false };
      delete out[key];
      return { labels: out, set: true };
    }
    if (!isValidLabel(label)) return { labels: out, set: false };
    if (!hasOwn(out, key) && Object.keys(out).length >= LABEL_CAP) return { labels: out, set: false };
    // نفس التسمية نفس الطابع — إعادة رندر لا تغيّر شيئًا (إسناد متسامح)
    const entry = { l: label, ts: Math.floor(t) };
    if (out[key] && out[key].l === entry.l && out[key].ts === entry.ts) return { labels: out, set: true };
    out[key] = entry;
    return { labels: out, set: true };
  }

  // قراءة متسامحة — مدخل سليم فقط يعود، والتالف كأنه غير موجود (لا يرمي)
  function labelFor(labels, convId) {
    if (!labels || typeof labels !== "object" || Array.isArray(labels)) return null;
    const key = normConvId(convId);
    if (!key || !hasOwn(labels, key)) return null;
    const e = labels[key];
    if (!e || typeof e !== "object" || Array.isArray(e)) return null;
    if (!isValidLabel(e.l)) return null;
    const ts = Number(e.ts);
    if (!Number.isFinite(ts)) return null;
    return { l: e.l, ts };
  }

  // عدّادات التسميات — للمؤشرات ولا تعتمد إلا على المدخلات السليمة
  function counts(labels) {
    const out = { new: 0, prep: 0, done: 0, total: 0 };
    if (!labels || typeof labels !== "object" || Array.isArray(labels)) return out;
    for (const k of Object.keys(labels)) {
      const v = labelFor(labels, k);
      if (!v) continue;
      out[v.l] += 1;
      out.total += 1;
    }
    return out;
  }

  // اقتصاص السقف — الأقدم تسميةً (ts) يُسقط أولًا؛ يعيد عدد المسقوط
  function trimLabels(labels) {
    if (!labels || typeof labels !== "object" || Array.isArray(labels)) return 0;
    const keys = Object.keys(labels);
    if (keys.length <= LABEL_CAP) return 0;
    const sorted = keys
      .map((k) => [k, labels[k] && Number(labels[k].ts) ? Number(labels[k].ts) : 0])
      .sort((a, b) => a[1] - b[1]);
    let dropped = 0;
    for (const [k] of sorted.slice(0, keys.length - LABEL_CAP)) { delete labels[k]; dropped++; }
    return dropped;
  }

  return { CONVO_LABELS, LABEL_CAP, isValidLabel, normConvId, setLabel, labelFor, counts, trimLabels, hasOwn, plainCopy };
});
