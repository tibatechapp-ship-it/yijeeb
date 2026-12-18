// Yijeeb N12 — بطاقة أداء سبعة أيام محلية (بدأت / أُجيبت / متوسط أول رد)
// زبدة بطاقات Meta Business السبعة أيام بلا جمع بيانات واحد: كلها تُحسب محليًا
// من سجل طلبات التاجر (ن3) على جهازه — بلا نداء شبكي ولا عدّاد خادمي،
// وصفر ميتاداتا حتى في طبقة الأعمال. قراءة خالصة فوق السجل: لا تعدّل ولا تلمس طبقة التشفير.
// تصدير مزدوج: window في المتصفح، module.exports في Node (للاختبارات).
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijInsights = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  "use strict";

  const WEEK_DAYS = 7; // نافذة البطاقة: آخر سبعة أيام شاملة اليوم

  // منتصف الليل المحلي — نفس قاعدة merchantStats (ن3) لتطابق عدّادات اليوم
  function dayStartOf(now) {
    const d = new Date(Number(now));
    if (Number.isNaN(d.getTime())) return 0;
    d.setHours(0, 0, 0, 0);
    return d.getTime();
  }

  // مفتاح اليوم المحلي "YYYY-MM-DD" — لتسمية صفوف البطاقة
  function dayKeyOf(ts) {
    const d = new Date(Number(ts));
    if (Number.isNaN(d.getTime())) return null;
    const m = String(d.getMonth() + 1).padStart(2, "0");
    const day = String(d.getDate()).padStart(2, "0");
    return d.getFullYear() + "-" + m + "-" + day;
  }

  // نوافذ الأيام السبعة من الأقدم للأحدث — اليوم آخرها؛ الحدود [start, end)
  function weekWindows(now, days) {
    const n = Number.isInteger(days) && days > 0 && days <= 31 ? days : WEEK_DAYS;
    const t = Number(now);
    if (!Number.isFinite(t) || t < 0) return [];
    const start = dayStartOf(t);
    const out = [];
    for (let i = n - 1; i >= 0; i--) {
      // v4-د10: تطبيع منتصف الليل المحلي — الطرح الخام 86400000 كان ينحرف الحدود ساعة
      // بعد انتقال التوقيت الصيفي (مستخدمو en/fr) فيُنسب منتصف الليل لليوم الخطأ
      const s = dayStartOf(start - i * 86400000);
      out.push({ start: s, end: s + 86400000, key: dayKeyOf(s) });
    }
    return out;
  }

  // قراءة متسامحة لمدخل سجل — المدخل التالف كأنه غير موجود (لا يرمي أبدًا)
  function readEntry(e) {
    if (!e || typeof e !== "object" || Array.isArray(e)) return null;
    const createdAt = e.createdAt == null ? NaN : Number(e.createdAt);
    if (!Number.isFinite(createdAt)) return null;
    const out = { createdAt, selfCreated: e.selfCreated === true };
    if (e.firstTouchTs != null) {
      const ft = Number(e.firstTouchTs);
      if (Number.isFinite(ft)) out.firstTouchTs = ft;
    }
    return out;
  }

  // البطاقة: لكل يوم — بدأت (طلبات أُنشئت فيه)، أُجيبت (أول رد من جهاز التاجر وقع فيه)،
  // متوسط زمن أول رد للأجوبة القعت فيه؛ والإجمالي على النافذة كلها.
  // طلب صادر من التاجر نفسه (selfCreated) لا يُحسب أجوبةً — لا أحد يطاردني (قاعدة ن3).
  function weeklyStats(ledger, opts) {
    const now = opts && Number.isFinite(Number(opts.now)) ? Number(opts.now) : Date.now();
    const days = weekWindows(now, opts && opts.days);
    const entries = ledger && typeof ledger === "object" && !Array.isArray(ledger)
      ? Object.values(ledger).map(readEntry).filter(Boolean)
      : [];
    const rows = days.map((w) => {
      const started = entries.filter((e) => e.createdAt >= w.start && e.createdAt < w.end).length;
      const answered = entries.filter(
        (e) => e.selfCreated === false && e.firstTouchTs != null
          && e.firstTouchTs >= w.start && e.firstTouchTs < w.end
      );
      const avgMs = answered.length
        ? Math.round(answered.reduce((s, e) => s + (e.firstTouchTs - e.createdAt), 0) / answered.length)
        : null;
      return { key: w.key, start: w.start, end: w.end, started, answered: answered.length, avgMs, measured: answered.length };
    });
    const first = days.length ? days[0].start : 0;
    // الإجمالي على النافذة بالضبط — لا تسرب لمدخلات خارجها (أقدم/أحدث)
    const lastEnd = days.length ? days[days.length - 1].end : 0;
    const windowEntries = entries.filter((e) => e.createdAt >= first && e.createdAt < lastEnd);
    const startedTotal = windowEntries.length;
    const answeredAll = windowEntries.filter(
      (e) => e.selfCreated === false && e.firstTouchTs != null
    );
    const avgTotal = answeredAll.length
      ? Math.round(answeredAll.reduce((s, e) => s + (e.firstTouchTs - e.createdAt), 0) / answeredAll.length)
      : null;
    return {
      days: rows,
      totals: { started: startedTotal, answered: answeredAll.length, avgMs: avgTotal, measured: answeredAll.length },
    };
  }

  return { WEEK_DAYS, dayStartOf, dayKeyOf, weekWindows, readEntry, weeklyStats };
});
