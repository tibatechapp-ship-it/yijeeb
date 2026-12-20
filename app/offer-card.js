// ============================================================
// Yijeeb Offer-Card — بطاقات العروض المشفرة ({ k: "offer" }) — W4-م2
// تلتزم دستور المستودع: بلا String() عشوائي، بلا تلوث نموذج أولي
// (hasOwn حصرًا)، ورفض آمن لأي شكل غريب. النوع الخادمي يبقى نصًا —
// الحاوية تعبر sealEnvelope كأي رسالة والخادم أعمى عن محتواها.
// جسر الطلب: toOrderEnv ينتج حمولة متوافقة مع YijMerchant.orderEnv
// ({ sid, s, n }) حرفيًا — بلا أي تغيير خادمي.
// تصدير مزدوج: window.YijOfferCard في المتصفح، module.exports في Node.
// ============================================================
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijOfferCard = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  "use strict";

  const PLATFORMS = ["instagram", "snapchat", "web"];
  const MAX_TITLE = 80;
  const MAX_HANDLE = 40;
  const MAX_URL = 320;
  const MAX_PRICE = 1000000;
  const MAX_ID = 64;

  const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

  function cleanText(val, maxLen) {
    if (typeof val !== "string") return "";
    const trimmed = val.trim();
    return trimmed ? trimmed.slice(0, maxLen) : "";
  }

  function detectPlatform(url) {
    if (typeof url !== "string") return "web";
    try {
      const parsed = new URL(url.trim());
      if (parsed.protocol !== "https:") return "web";
      const host = parsed.hostname.toLowerCase();
      if (host === "instagram.com" || host === "www.instagram.com" || host === "instagr.am") {
        return "instagram";
      }
      if (host === "snapchat.com" || host === "www.snapchat.com" || host === "story.snapchat.com") {
        return "snapchat";
      }
      return "web";
    } catch {
      return "web";
    }
  }

  // https حصرًا — يرفض javascript: و data: و http: لحماية CSP وأمن الروابط
  function sanitizeHttpsUrl(raw) {
    if (typeof raw !== "string") return null;
    const t = raw.trim();
    if (!t || t.length > MAX_URL) return null;
    try {
      const u = new URL(t);
      if (u.protocol !== "https:") return null;
      return u.toString();
    } catch {
      return null;
    }
  }

  function normalizeHandle(raw) {
    if (typeof raw !== "string") return "";
    const t = raw.trim();
    if (!t) return "";
    const stripped = t
      .replace(/^https?:\/\/(www\.)?(instagram\.com|snapchat\.com\/add)\//i, "")
      .replace(/[/?#].*$/, "")
      .replace(/^@+/, "")
      .replace(/[^a-zA-Z0-9._-]/g, "")
      .slice(0, MAX_HANDLE - 1);
    return stripped ? "@" + stripped : "";
  }

  function validPrice(n) {
    return typeof n === "number" && Number.isFinite(n) && n >= 0 && n <= MAX_PRICE;
  }

  // بنّاء حمولة العرض المشفرة — تُرسل داخل { k: "offer", o }
  function offerEnv(input) {
    if (!input || typeof input !== "object" || Array.isArray(input)) return null;
    const oid = cleanText(input.oid, MAX_ID);
    const title = cleanText(input.title, MAX_TITLE);
    if (!oid || !title) return null;
    if (!validPrice(input.priceAfter) || input.priceAfter <= 0) return null;

    const priceBefore = validPrice(input.priceBefore) && input.priceBefore >= input.priceAfter
      ? input.priceBefore
      : input.priceAfter;

    const url = input.url ? sanitizeHttpsUrl(input.url) : null;
    if (input.url && !url) return null;

    const platform = url ? detectPlatform(url) : (
      typeof input.platform === "string" && PLATFORMS.indexOf(input.platform) >= 0
        ? input.platform
        : "web"
    );

    const o = Object.create(null);
    o.oid = oid;
    o.t = title;
    o.pa = Math.round(input.priceAfter * 100) / 100;
    o.pb = Math.round(priceBefore * 100) / 100;
    o.pf = platform;

    const handle = normalizeHandle(input.handle);
    if (handle) o.h = handle;
    if (url) o.u = url;
    if (typeof input.expiresAt === "number" && Number.isFinite(input.expiresAt) && input.expiresAt > 0) {
      o.exp = Math.floor(input.expiresAt);
    }

    // مرفق الصورة المشفر في التخزين الدائم — لا رابط CDN خارجي ينتهي صلاحيته
    const mediaId = cleanText(input.mediaId, MAX_ID);
    if (mediaId && /^[a-f0-9]{16,64}$/i.test(mediaId)) o.m = mediaId.toLowerCase();

    return { k: "offer", o: Object.assign({}, o) };
  }

  // مدقق حمولة واردة قبل العرض — كل حقولها الملكية hasOwn (لا وراثة نموذج أولي)
  function isOfferEnv(env) {
    if (!env || typeof env !== "object" || Array.isArray(env)) return null;
    if (!hasOwn(env, "k") || env.k !== "offer") return null;
    if (!hasOwn(env, "o") || !env.o || typeof env.o !== "object" || Array.isArray(env.o)) return null;

    const src = env.o;
    if (!hasOwn(src, "oid") || !hasOwn(src, "t") || !hasOwn(src, "pa") || !hasOwn(src, "pb")) {
      return null;
    }
    return offerEnv({
      oid: src.oid,
      title: src.t,
      priceAfter: src.pa,
      priceBefore: src.pb,
      platform: hasOwn(src, "pf") ? src.pf : "web",
      handle: hasOwn(src, "h") ? src.h : "",
      url: hasOwn(src, "u") ? src.u : "",
      expiresAt: hasOwn(src, "exp") ? src.exp : 0,
      mediaId: hasOwn(src, "m") ? src.m : "",
    });
  }

  // تحويل العرض المُدقق بضغطة واحدة إلى أول حالة طلب متوافقة مع YijMerchant
  function toOrderEnv(validOfferEnv, sid, note) {
    const checked = isOfferEnv(validOfferEnv);
    if (!checked) return null;
    const cleanSid = cleanText(sid, MAX_ID);
    if (!cleanSid) return null;
    const extra = cleanText(note, 120);
    const label = extra ? checked.o.t + " — " + extra : checked.o.t;
    return {
      k: "order",
      o: {
        sid: cleanSid,
        s: "received",
        n: label.slice(0, 200),
      },
    };
  }

  // استخراج عرض أولي من بارامترات Web Share Target (?title=&text=&url=)
  function parseShareTarget(searchString) {
    if (typeof searchString !== "string" || !searchString) return null;
    let sp;
    try { sp = new URLSearchParams(searchString); } catch { return null; }
    const rawUrl = sp.get("url") || "";
    const rawText = sp.get("text") || "";
    const rawTitle = sp.get("title") || "";

    // تطبيقات التواصل تضع الرابط أحيانًا داخل حقل text
    const urlMatch = rawText.match(/https:\/\/[^\s]+/i);
    const safeUrl = sanitizeHttpsUrl(rawUrl) || (urlMatch ? sanitizeHttpsUrl(urlMatch[0]) : null);
    const title = cleanText(rawTitle || rawText.replace(/https?:\/\/[^\s]+/gi, ""), MAX_TITLE);

    if (!safeUrl && !title) return null;
    return {
      title,
      url: safeUrl || "",
      platform: safeUrl ? detectPlatform(safeUrl) : "web",
    };
  }

  return {
    PLATFORMS,
    detectPlatform,
    sanitizeHttpsUrl,
    normalizeHandle,
    offerEnv,
    isOfferEnv,
    toOrderEnv,
    parseShareTarget,
  };
});
