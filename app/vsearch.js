// Yijeeb N8/N9 — تفريغ الصوتيات العربي محليًا + بحث موحد عبر كل المحادثات
// ن8: سجل تفريغ محلي خالص لكل رسالة صوتية (نص + مصدر) — القاعدة الثالثة من الخطة:
//   التفريغ على الجهاز حصرًا؛ لا مسار سحابي في الكود إطلاقًا. نقطة وصل نموذج الجهاز
//   window.YijAsr.transcribe موثقة في app.js — إذا غاب، التفريغ اليدوي (إملاء المستخدم
//   نفسه على جهازه) هو المسار الوحيد. ما زال المستخدم يملك نقله/حذفه محليًا.
// ن9: فهرس موحد (نص + صوت مفكوك + ملف) فوق ما فُكّ محليًا — فهرس على الجهاز،
//   والتخزين بسقوف (نمط سقوف الرتشة والسجل) بلا نمو بلا حدود.
// مطابقة عربية متسامحة: تشكيل/تطويل يسقط، أإآ→ا، ة→ه، ى→ي، ؤ→و، ئ→ي — لِبحث يستحق الثقة.
// تصدير مزدوج: window في المتصفح، module.exports في Node (للاختبارات).
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijVSearch = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  "use strict";

  // ===== التطبيع العربي — أساس المطابقة للنظامين (ن8 ون9) =====
  function normAr(s) {
    if (typeof s !== "string") return "";
    let t = s.toLowerCase();
    t = t.replace(/[\u064B-\u065F\u0670\u0640]/g, ""); // تشكيل + تطويل
    t = t.replace(/[أإآٱ]/g, "ا").replace(/ة/g, "ه")
      .replace(/[ى]/g, "ي").replace(/ؤ/g, "و").replace(/ئ/g, "ي");
    t = t.replace(/[^\p{L}\p{N}\s]/gu, " "); // علامات ورموز → فراغ
    t = t.replace(/\s+/g, " ").trim();
    return t;
  }

  // ===== ن8: سجل التفريغ المحلي =====
  const TRANSCRIPT_CAP = 200;   // سقف التفريغات — لا نمو بلا حدود
  const TEXT_MAX = 4000;        // سقف نص التفريغ الواحد
  const SRC_ALLOWED = ["device", "manual"]; // مصدر النص — device = نموذج الجهاز

  function transcriptEntry(convId, mid, text, ts, src) {
    if (src != null && SRC_ALLOWED.indexOf(src) < 0) return null;
    const t = typeof text === "string" ? text.trim() : "";
    if (!t || t.length > TEXT_MAX) return null;
    if (src == null) return null; // المصدر صريح دائمًا — لا افتراض صامت
    const tsN = Number(ts);
    if (!Number.isFinite(tsN)) return null;
    return { convId: String(convId), mid: String(mid), t, ts: tsN, src };
  }

  // إضافة/تحديث تفريغ — آخر كتابة تفوز (نمط الأحدث يفوز)
  function transcriptAdd(store, ev) {
    if (!store || typeof store !== "object" || Array.isArray(store)) return null;
    if (!ev || typeof ev !== "object") return null;
    const v = transcriptEntry(ev.convId, ev.mid, ev.t, ev.ts, ev.src);
    if (!v) return null;
    const ck = String(v.convId);
    // تحصين RV-ع3: خلية تالفة (قيمة أولية من localStorage مشوّه) تُستبدل خلية سليمة بلا رمي
    const cur = store[ck];
    if (!cur || typeof cur !== "object" || Array.isArray(cur)) store[ck] = {};
    store[ck][String(v.mid)] = { t: v.t, ts: v.ts, src: v.src };
    return store[ck][String(v.mid)];
  }

  function transcriptsFromRecords(records) {
    const out = {};
    if (!Array.isArray(records)) return out;
    const sorted = records
      .filter((r) => r && typeof r === "object")
      .slice()
      .sort((a, b) => (Number(a.ts) || 0) - (Number(b.ts) || 0));
    for (const r of sorted) transcriptAdd(out, r);
    return out;
  }

  function transcriptGet(store, convId, mid) {
    if (!store || typeof store !== "object") return null;
    const c = store[String(convId)];
    if (!c || typeof c !== "object") return null;
    const rec = c[String(mid)];
    // تحصين RV-ع3: قيمة مخزنة تالفة (من localStorage مشوّه) تُعاد كلا — لا تسرب شكل غريب
    return rec && typeof rec === "object" && !Array.isArray(rec) ? rec : null;
  }

  // حذف تفريغ (حق المستخدم في النقل/الحذف محليًا)
  function transcriptRemove(store, convId, mid) {
    if (!store || typeof store !== "object") return false;
    const c = store[String(convId)];
    // تحصين RV-ع3: خلية تالفة (قيمة أولية من localStorage مشوّه) تُرفض بلا رمي
    if (!c || typeof c !== "object") return false;
    const key = String(mid);
    if (c[key] == null) return false;
    delete c[key];
    return true;
  }

  function trimTranscripts(store) {
    if (!store || typeof store !== "object" || Array.isArray(store)) return 0;
    const flat = [];
    for (const [ck, cell] of Object.entries(store)) {
      if (!cell || typeof cell !== "object") continue;
      for (const [mid, rec] of Object.entries(cell)) {
        flat.push([ck, mid, rec && Number.isFinite(rec.ts) ? rec.ts : 0]);
      }
    }
    if (flat.length <= TRANSCRIPT_CAP) return 0;
    flat.sort((a, b) => a[2] - b[2]);
    let dropped = 0;
    for (const [ck, mid] of flat.slice(0, flat.length - TRANSCRIPT_CAP)) {
      if (store[ck]) { delete store[ck][mid]; dropped++; }
    }
    for (const ck of Object.keys(store)) {
      if (store[ck] && !Object.keys(store[ck]).length) delete store[ck];
    }
    return dropped;
  }

  // بحث داخل تفريغات محادثة — تطبيع الطرفين فـ«الطلبُ» تجد «طلب»
  function searchTranscripts(store, convId, q) {
    const nq = normAr(q);
    if (!nq) return [];
    const c = store && typeof store === "object" ? store[String(convId)] : null;
    if (!c) return [];
    const out = [];
    for (const [mid, rec] of Object.entries(c)) {
      if (!rec || typeof rec !== "object" || typeof rec.t !== "string") continue;
      const nt = normAr(rec.t);
      if (nt.indexOf(nq) >= 0) out.push({ convId: String(convId), mid, t: rec.t, ts: rec.ts || 0, src: rec.src });
    }
    out.sort((a, b) => b.ts - a.ts);
    return out;
  }

  // ===== ن9: الفهرس الموحد عبر كل المحادثات =====
  const INDEX_CAP = 1500;         // سقف الفهرس الإجمالي — الأقدم طابعًا يسقط أولًا
  const STORED_TEXT_MAX = 200;    // ما يُخزن من النص للعرض والبحث
  const KINDS_ALLOWED = ["text", "voice", "file"];
  const SEARCH_RESULT_CAP = 50;   // سقف النتائج المعادة

  function indexRec(convId, mid, kind, text, who, ts) {
    if (KINDS_ALLOWED.indexOf(kind) < 0) return null;
    const x = typeof text === "string" ? text.trim().slice(0, STORED_TEXT_MAX) : "";
    if (!x) return null;
    const tsN = Number(ts);
    if (!Number.isFinite(tsN)) return null;
    const w = who == null ? "" : String(who).slice(0, 64);
    return { convId: String(convId), mid: String(mid), kind, x, who: w, ts: tsN };
  }

  // إضافة/تحديث سجل فهرس — آخر كتابة تفوز (الرسالة المعدلة تحل محل القديمة)
  function indexAdd(idx, ev) {
    if (!idx || typeof idx !== "object" || Array.isArray(idx)) return null;
    if (!ev || typeof ev !== "object") return null;
    const v = indexRec(ev.convId, ev.mid, ev.kind, ev.text, ev.who, ev.ts);
    if (!v) return null;
    const ck = String(v.convId);
    // تحصين RV-ع3: خلية تالفة (قيمة أولية من localStorage مشوّه) تُستبدل خلية سليمة بلا رمي
    const cur = idx[ck];
    if (!cur || typeof cur !== "object" || Array.isArray(cur)) idx[ck] = {};
    idx[ck][String(v.mid)] = { kind: v.kind, x: v.x, who: v.who, ts: v.ts };
    return idx[ck][String(v.mid)];
  }

  function indexFromRecords(records) {
    const out = {};
    if (!Array.isArray(records)) return out;
    const sorted = records
      .filter((r) => r && typeof r === "object")
      .slice()
      .sort((a, b) => (Number(a.ts) || 0) - (Number(b.ts) || 0));
    for (const r of sorted) indexAdd(out, r);
    return out;
  }

  function trimIndex(idx) {
    if (!idx || typeof idx !== "object" || Array.isArray(idx)) return 0;
    const flat = [];
    for (const [ck, cell] of Object.entries(idx)) {
      if (!cell || typeof cell !== "object") continue;
      for (const [mid, rec] of Object.entries(cell)) {
        flat.push([ck, mid, rec && Number.isFinite(rec.ts) ? rec.ts : 0]);
      }
    }
    if (flat.length <= INDEX_CAP) return 0;
    flat.sort((a, b) => a[2] - b[2]);
    let dropped = 0;
    for (const [ck, mid] of flat.slice(0, flat.length - INDEX_CAP)) {
      if (idx[ck]) { delete idx[ck][mid]; dropped++; }
    }
    for (const ck of Object.keys(idx)) {
      if (idx[ck] && !Object.keys(idx[ck]).length) delete idx[ck];
    }
    return dropped;
  }

  // نقاط المطابقة: كلمة كاملة = 2، بادئة كلمة = 1.5، جزء من النص = 1 — ثم الأحدث
  function scoreText(normText, nq, words) {
    if (normText === nq) return 3;
    if (words.indexOf(nq) >= 0) return 2;
    if (words.some((w) => w.startsWith(nq))) return 1.5;
    if (normText.indexOf(nq) >= 0) return 1;
    return 0;
  }

  // البحث الموحد — يعيد نتائج مرتبة {convId, mid, kind, x, who, ts, score}
  function searchAll(idx, q, opts) {
    const nq = normAr(q);
    if (!nq) return [];
    const o = opts && typeof opts === "object" ? opts : {};
    const only = Array.isArray(o.convIds) && o.convIds.length
      ? new Set(o.convIds.map((c) => String(c))) : null;
    const kinds = Array.isArray(o.kinds) && o.kinds.length ? new Set(o.kinds) : null;
    const out = [];
    for (const [ck, cell] of Object.entries(idx || {})) {
      if (!cell || typeof cell !== "object") continue;
      if (only && !only.has(ck)) continue;
      for (const [mid, rec] of Object.entries(cell)) {
        if (!rec || typeof rec !== "object") continue;
        if (kinds && !kinds.has(rec.kind)) continue;
        const nt = normAr(rec.x || "");
        // كلمات النص نفسها هي محكّ النقاط — لا كلمات الاستعلام (درس أول تشغيل)
        const score = scoreText(nt, nq, nt.split(" "));
        if (score <= 0) continue;
        out.push({ convId: ck, mid, kind: rec.kind, x: rec.x, who: rec.who || "", ts: rec.ts || 0, score });
      }
    }
    out.sort((a, b) => b.score - a.score || b.ts - a.ts);
    return out.slice(0, SEARCH_RESULT_CAP);
  }

  return {
    TRANSCRIPT_CAP, TEXT_MAX, SRC_ALLOWED, INDEX_CAP, STORED_TEXT_MAX, KINDS_ALLOWED, SEARCH_RESULT_CAP,
    normAr, transcriptEntry, transcriptAdd, transcriptsFromRecords, transcriptGet, transcriptRemove,
    trimTranscripts, searchTranscripts,
    indexRec, indexAdd, indexFromRecords, trimIndex, searchAll,
  };
});
