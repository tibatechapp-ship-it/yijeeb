// Yijeeb N1 — كتالوج التاجر المشفر: بنود وأسعار داخل الحاوية {k} نفسها
// النوع الخارجي يبقى نصًا ثابتًا — لا نوع خادمي جديد ولا مسار إضافي (صفر ميتاداتا حتى في الأعمال).
// حقل att (اختياري) لكل بند يحمل معرف مرفق مشفر hex-32 لصورة البند — الشكل السلكي جاهز اليوم،
// وواجهة الصور تربطه لاحقًا بمسار media-e2ee القائم بلا أي تغيير في التنسيق.
// تصدير مزدوج: window في المتصفح، module.exports في Node (للاختبارات).
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijCatalog = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  "use strict";

  const CATALOG_MAX_ITEMS = 50;   // سقف البنود — لا نمو بلا حدود (نمط سقوف الرتشة والسجل)
  const CONV_CAP = 200;           // سقف المحادثات المحفوظ كتالوجها محليًا
  const ITEM_NAME_MAX = 80;
  const ITEM_PRICE_MAX = 24;
  const ITEM_DESC_MAX = 200;
  const ITEM_ID_MAX = 32;
  const REV_MAX = 999999999;
  const ATT_RE = /^[0-9a-f]{32}$/i; // معرف المرفق كما يفرضه الخادم (hex-32 ضد اجتياز المسار)

  function cleanStr(v, max) {
    if (typeof v !== "string") return null;
    const s = v.trim();
    if (!s || s.length > max) return null;
    return s;
  }

  function isValidItem(it) {
    if (!it || typeof it !== "object" || Array.isArray(it)) return null;
    const id = cleanStr(it.id, ITEM_ID_MAX);
    const n = cleanStr(it.n, ITEM_NAME_MAX);
    const p = cleanStr(it.p, ITEM_PRICE_MAX);
    if (!id || !n || !p) return null;
    const out = { id, n, p };
    // الصرامة موحّدة (كما في isOrderEnv): أي حقل حاضر تالف = رفض المظروف كله — لا إسقاط صامت
    if (it.d != null) {
      const d = cleanStr(it.d, ITEM_DESC_MAX);
      if (!d) return null;
      out.d = d;
    }
    if (it.att != null) {
      if (typeof it.att !== "string" || !ATT_RE.test(it.att)) return null;
      out.att = it.att.toLowerCase();
    }
    return out;
  }

  // بنّاء حمولة الكتالوج المشفرة — تُغلف عبر sealEnvelope كأي رسالة، ولا نوع خادمي جديد.
  // البناء صارم (إصدار عدد صحيح حقيقي — لا تحويل نصي)، والقراءة متسامحة عبر Number()
  function catalogEnv(items, rev) {
    if (!Array.isArray(items) || !items.length || items.length > CATALOG_MAX_ITEMS) return null;
    const r = rev == null ? 1 : rev;
    if (!Number.isInteger(r) || r < 1 || r > REV_MAX) return null;
    const norm = [];
    for (const it of items) {
      const v = isValidItem(it);
      if (!v) return null;
      norm.push(v);
    }
    return { k: "catalog", o: { items: norm, r } };
  }

  // مدقق حمولة واردة — يرفض أي شكل غريب فورًا (نفس انضباط isOrderEnv، تحصين RV-ع3)
  function isCatalogEnv(env) {
    if (!env || typeof env !== "object" || env.k !== "catalog") return null;
    const o = env.o;
    if (!o || typeof o !== "object" || Array.isArray(o)) return null;
    const r = Number(o.r);
    if (!Number.isInteger(r) || r < 1 || r > REV_MAX) return null;
    if (!Array.isArray(o.items) || !o.items.length || o.items.length > CATALOG_MAX_ITEMS) return null;
    const items = [];
    for (const it of o.items) {
      const v = isValidItem(it);
      if (!v) return null;
      items.push(v);
    }
    return { items, rev: r };
  }

  // معرف بند فريد محلي — بلا أي نداء شبكة
  function genItemId() {
    return ("c" + Date.now().toString(36) + Math.random().toString(36).slice(2, 10)).slice(0, ITEM_ID_MAX);
  }

  // السجل المحلي: كتالوج واحد قائم لكل محادثة — الأحدث إصدارًا يفوز (أحادي الاتجاه)،
  // وإعادة التغذية بنفس الحدث لا تغيّر شيئًا (إسناد متسامح مع إعادة الرندر).
  // درس fast-check (جولة 2026-12-16): String({toString:null}) يرمي — المفتاح مقصور
  // على النص والرقم المحدود حصرًا، وكل ما عدا ذلك رفض صامت.
  function convKeyOf(v) {
    if (typeof v === "string") return v || null;
    if (typeof v === "number" && Number.isFinite(v)) return String(v);
    return null;
  }
  function applyCatalog(catalogs, convId, env, ts) {
    if (!catalogs || typeof catalogs !== "object" || Array.isArray(catalogs)) return null;
    const v = isCatalogEnv(env);
    if (!v) return null;
    const t = Number(ts);
    if (!Number.isFinite(t)) return null;
    const key = convKeyOf(convId);
    if (!key) return null;
    const cur = catalogs[key];
    if (cur && (v.rev < cur.rev || (v.rev === cur.rev && t <= cur.ts))) return cur; // قديم أو مكرر
    const entry = { rev: v.rev, ts: t, items: v.items, count: v.items.length };
    catalogs[key] = entry;
    return entry;
  }

  // بناء السجل كاملًا من سجل أحداث (يُرتّب زمنيًا داخليًا)
  function catalogsFromRecords(records) {
    const out = {};
    if (!Array.isArray(records)) return out;
    const sorted = records
      .filter((r) => r && typeof r === "object")
      .slice()
      .sort((a, b) => (Number(a.ts) || 0) - (Number(b.ts) || 0));
    for (const r of sorted) applyCatalog(out, r.convId, r.env, r.ts);
    return out;
  }

  // اقتصاص السجل للسقف — الأقدم استخدامًا (ts) يُسقط أولًا
  function trimCatalogs(catalogs) {
    if (!catalogs || typeof catalogs !== "object") return 0;
    const keys = Object.keys(catalogs);
    if (keys.length <= CONV_CAP) return 0;
    const sorted = keys
      .map((k) => [k, catalogs[k] && catalogs[k].ts ? catalogs[k].ts : 0])
      .sort((a, b) => a[1] - b[1]);
    let dropped = 0;
    for (const [k] of sorted.slice(0, keys.length - CONV_CAP)) { delete catalogs[k]; dropped++; }
    return dropped;
  }

  return {
    CATALOG_MAX_ITEMS, CONV_CAP, ITEM_NAME_MAX, ITEM_PRICE_MAX, ITEM_DESC_MAX, ITEM_ID_MAX, REV_MAX,
    genItemId, catalogEnv, isCatalogEnv, applyCatalog, catalogsFromRecords, trimCatalogs,
  };
});
