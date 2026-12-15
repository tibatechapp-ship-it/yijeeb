// Yijeeb N6 — مرشحات القائمة والمثبتات: كل/غير مقروء/مجموعات/مثبت + تثبيت المحادثات
// محلي خالص: التثبيت خريطة {convId: ts} على الجهاز (localStorage)، والمرشح دالة نقية
// فوق state.convs القائمة — لا نوع خادمي جديد ولا نداء شبكة (صفر ميتاداتا).
// تصدير مزدوج: window في المتصفح، module.exports في Node (للاختبارات).
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijListFilters = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  "use strict";

  // المرشحات الأربعة — ثابتة الحرفية (تُعرض بترتيبها)
  const LIST_FILTERS = ["all", "unread", "groups", "pinned"];
  const PIN_CAP = 20; // سقف التثبيت — لا نمو بلا حدود (نمط سقوف الرتشة والكتالوج)

  // شرط كل مرشح — مرجع واحد يُختبر، والقيم الغريبة تعود "all"
  function filterPredicate(filter, activeConvId) {
    switch (filter) {
      case "unread":
        // نفس قاعدة شارة غير المقروء في renderList: المحادثة المفتوحة مقروءة فعلًا
        // (مطابقة نصية للمعرف — المحادثة قد تحمل معرفًا رقميًا والنافذة نصًا)
        return (c) => (c.unread || 0) > 0 && String(c.id) !== String(activeConvId);
      case "groups":
        // المجموعات والقنوات — نفس تعريف نافذة المجموعات (renderGroups)
        return (c) => c.type !== "dm";
      case "pinned":
        return (c) => true; // يُقتصد بالخريطة — انظر applyFilter
      default:
        return () => true;
    }
  }

  // تطبيق المرشح + الترتيب: المثبت أولًا (الأحدث نشاطًا داخل كل طبقة) — لا يعدّل المصدر
  // مرشح "pinned" يقتصد بالخريطة مباشرة، وتُحفظ حالة التثبيت خارج القائمة.
  function applyFilter(convs, filter, pins, activeConvId) {
    if (!Array.isArray(convs)) return [];
    const p = pins && typeof pins === "object" && !Array.isArray(pins) ? pins : {};
    const byTime = (a, b) => (b.lastTime || b.createdAt || 0) - (a.lastTime || a.createdAt || 0);
    const pinned = convs.filter((c) => c && p[String(c.id)] != null).sort(byTime);
    const rest = convs.filter((c) => c && p[String(c.id)] == null);
    let out;
    if (filter === "pinned") {
      out = pinned;
    } else if (filter === "all") {
      out = pinned.concat(rest);
    } else {
      const pred = filterPredicate(filter, activeConvId);
      out = pinned.filter(pred).concat(rest.filter(pred));
    }
    return out;
  }

  // عدّادات الشارات للرقائق — غير مقروء يحسب فقط ما يراه المرشح فعلًا
  function filterCounts(convs, pins, activeConvId) {
    const p = pins && typeof pins === "object" && !Array.isArray(pins) ? pins : {};
    const list = Array.isArray(convs) ? convs.filter(Boolean) : [];
    const unread = list.filter((c) => (c.unread || 0) > 0 && c.id !== activeConvId).length;
    const groups = list.filter((c) => c.type !== "dm").length;
    const pinnedN = list.filter((c) => p[String(c.id)] != null).length;
    return { all: list.length, unread, groups, pinned: pinnedN };
  }

  // درس fast-check (جولة 2026-12-16): String({toString:null}) يرمي TypeError —
  // معرف المحادثة مقصور على النص والرقم المحدود حصرًا
  function pinKey(convId) {
    if (typeof convId === "string") return convId && convId !== "undefined" && convId !== "null" ? convId : null;
    if (typeof convId === "number" && Number.isFinite(convId)) return String(convId);
    return null;
  }

  // تثبيت/إلغاء تثبيت — يعيد {pins, added} بلا تعديل الأصل، والسقف يرفض الإضافة صمتًا
  function togglePin(pins, convId, now) {
    const cur = pins && typeof pins === "object" && !Array.isArray(pins) ? { ...pins } : {};
    const key = pinKey(convId);
    if (key == null || key === "" || key === "undefined" || key === "null") return { pins: cur, added: false };
    if (cur[key] != null) { delete cur[key]; return { pins: cur, added: false }; }
    const t = Number(now);
    if (!Number.isFinite(t)) return { pins: cur, added: false };
    if (Object.keys(cur).length >= PIN_CAP) return { pins: cur, added: false };
    cur[key] = Math.floor(t);
    return { pins: cur, added: true };
  }

  // اقتصاص السقف — الأقدم تثبيتًا يسقط أولًا؛ يعيد عدد المسقوط
  function trimPins(pins) {
    if (!pins || typeof pins !== "object" || Array.isArray(pins)) return 0;
    const keys = Object.keys(pins);
    if (keys.length <= PIN_CAP) return 0;
    const sorted = keys.map((k) => [k, Number(pins[k]) || 0]).sort((a, b) => a[1] - b[1]);
    let dropped = 0;
    for (const [k] of sorted.slice(0, keys.length - PIN_CAP)) { delete pins[k]; dropped++; }
    return dropped;
  }

  return { LIST_FILTERS, PIN_CAP, filterPredicate, applyFilter, filterCounts, togglePin, trimPins };
});
