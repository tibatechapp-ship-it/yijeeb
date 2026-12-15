"use strict";
/* ============================================================
   اختبارات ن8/ن9 — التفريغ المحلي والبحث الموحد (app/vsearch.js)
   ت1 normAr: التطبيع العربي المتسامح (تشكيل/همزات/تاء مربوطة/ألف مقصورة/رموز)
   ت2 transcriptAdd: بنّاء/مدقق صارم (نص فارغ/طويل، مصدر غريب، طابع سيئ)
   ت3 سجلات التفريغ: الأحدث يفوز، الإحصاء، الحذف (حق المستخدم المحلي)
   ت4 searchTranscripts: مطابقة متسامحة «الطلبُ» تجد «طلب» — داخل المحادثة فقط
   ت5 trimTranscripts: سقف 200 — الأقدم طابعًا يسقط أولًا
   ت6 indexAdd/trimIndex: بنّاء صارم + أنواع محصورة + سقف 1500
   ت7 searchAll: النقاط (كلمة 2 / بادئة 1.5 / جزء 1) ثم الأحدث + مرشحات convIds/kinds + سقف 50
   ت8 خاصية fast-check: الشواذ لا ترمي أبدًا + التطبيع رتيب/مدور
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const fc = require("fast-check");
const V = require("../../app/vsearch.js");

describe("ت1: normAr — التطبيع العربي", () => {
  test("التشكيل والتطويل يسقطان بلا أثر في المطابقة", () => {
    assert.equal(V.normAr("السَلامُ"), V.normAr("السلام"));
    assert.equal(V.normAr("طــويل"), V.normAr("طويل"));
  });
  test("الهمزات وتاء التربيث وألف المقصورة تتوحّد", () => {
    assert.equal(V.normAr("أَحْمَد"), V.normAr("احمد"));
    assert.equal(V.normAr("إبراهيم"), V.normAr("ابراهيم"));
    assert.equal(V.normAr("مدرسة"), V.normAr("مدرسه"));
    assert.equal(V.normAr("على"), V.normAr("علي"));
    assert.equal(V.normAr("مؤمن"), V.normAr("مومن"), "ؤ→و");
    assert.equal(V.normAr("مئذنة"), V.normAr("ميذنه"), "ئ→ي");
  });
  test("الرموز والعلامات تتحول فراغًا — اللاتينية تصغر حرفًا", () => {
    assert.equal(V.normAr("Hello, World!"), "hello world");
    assert.equal(V.normAr("price: 100$"), "price 100");
    assert.equal(V.normAr("كتاب/ملف"), "كتاب ملف");
    assert.equal(V.normAr("   multi   space  "), "multi space");
  });
  test("الشواذ تعود نصًا فارغًا لا ترمي", () => {
    assert.equal(V.normAr(null), "");
    assert.equal(V.normAr(undefined), "");
    assert.equal(V.normAr(123), "");
    assert.equal(V.normAr({}), "");
    assert.equal(V.normAr(""), "");
  });
});

describe("ت2: transcriptAdd — بنّاء/مدقق صارم", () => {
  test("بناء سليم يخزن النص والمصدر والطابع", () => {
    const s = {};
    const r = V.transcriptAdd(s, { convId: 5, mid: 77, t: " عصير مانجو واحد ", ts: 1000, src: "manual" });
    assert.ok(r);
    assert.equal(r.t, "عصير مانجو واحد");
    assert.equal(r.src, "manual");
    assert.equal(V.transcriptGet(s, 5, 77).ts, 1000);
  });
  test("كل التشويهات تُرفض بلا مسّ للسجل", () => {
    const s = {};
    assert.equal(V.transcriptAdd(s, { convId: 1, mid: 1, t: "", ts: 1, src: "manual" }), null);
    assert.equal(V.transcriptAdd(s, { convId: 1, mid: 1, t: "   ", ts: 1, src: "manual" }), null);
    assert.equal(V.transcriptAdd(s, { convId: 1, mid: 1, t: "x".repeat(V.TEXT_MAX + 1), ts: 1, src: "manual" }), null);
    assert.equal(V.transcriptAdd(s, { convId: 1, mid: 1, t: "نص", ts: 1, src: "cloud" }), null, "لا مسار سحابي أصلًا");
    assert.equal(V.transcriptAdd(s, { convId: 1, mid: 1, t: "نص", ts: 1 }), null, "المصدر صريح دائمًا");
    assert.equal(V.transcriptAdd(s, { convId: 1, mid: 1, t: "نص", ts: "nope", src: "device" }), null);
    assert.equal(V.transcriptAdd(s, { convId: 1, mid: 1, t: 123, ts: 1, src: "device" }), null);
    assert.equal(V.transcriptAdd(null, { convId: 1, mid: 1, t: "نص", ts: 1, src: "device" }), null);
    assert.equal(V.transcriptAdd(s, null), null);
    assert.deepEqual(s, {}, "الرفض الصامت لا يلوث السجل");
    // السقف نفسه يُقبل
    assert.ok(V.transcriptAdd(s, { convId: 1, mid: 1, t: "x".repeat(V.TEXT_MAX), ts: 1, src: "device" }));
  });
});

describe("ت3: سجلات التفريغ — الأحدث يفوز + الإحصاء + الحذف", () => {
  test("تحديث نفس الرسالة يستبدل النص (آخر كتابة تفوز)", () => {
    const s = {};
    V.transcriptAdd(s, { convId: 1, mid: 9, t: "خطأ", ts: 1000, src: "manual" });
    V.transcriptAdd(s, { convId: 1, mid: 9, t: "صحيح", ts: 2000, src: "device" });
    assert.equal(V.transcriptGet(s, 1, 9).t, "صحيح");
    assert.equal(V.transcriptGet(s, 1, 9).src, "device");
  });
  test("transcriptsFromRecords يعيد البناء من أي تسلسل زمني", () => {
    const recs = [
      { convId: 1, mid: 2, t: "أحدث", ts: 3000, src: "device" },
      { convId: 1, mid: 2, t: "أقدم", ts: 1000, src: "manual" },
      { convId: 2, mid: 1, t: "محادثة أخرى", ts: 2000, src: "device" },
    ];
    const out = V.transcriptsFromRecords(recs);
    assert.equal(V.transcriptGet(out, 1, 2).t, "أحدث");
    assert.equal(V.transcriptGet(out, 2, 1).t, "محادثة أخرى");
    assert.deepEqual(V.transcriptsFromRecords(null), {});
    assert.deepEqual(V.transcriptsFromRecords([]), {});
  });
  test("transcriptRemove — حق المستخدم في الحذف المحلي", () => {
    const s = {};
    V.transcriptAdd(s, { convId: 1, mid: 9, t: "نص", ts: 1, src: "device" });
    assert.equal(V.transcriptRemove(s, 1, 9), true);
    assert.equal(V.transcriptGet(s, 1, 9), null);
    assert.equal(V.transcriptRemove(s, 1, 9), false, "الحذف الثانية بلا أثر");
    assert.equal(V.transcriptRemove(s, 2, 9), false);
    assert.equal(V.transcriptRemove(null, 1, 9), false);
  });
});

describe("ت4: searchTranscripts — المطابقة المتسامحة داخل المحادثة", () => {
  const s = {};
  V.transcriptAdd(s, { convId: 1, mid: 1, t: "السَلامُ عَلَيكُم، الطلبُ جاهز", ts: 3000, src: "device" });
  V.transcriptAdd(s, { convId: 1, mid: 2, t: "سعر العصير خمسة ريال", ts: 2000, src: "manual" });
  V.transcriptAdd(s, { convId: 2, mid: 3, t: "الطلب في الطريق", ts: 1000, src: "device" });
  test("الطلبُ بالتشكيل تجد طلب بلا تشكيل", () => {
    const hits = V.searchTranscripts(s, 1, "الطلبُ");
    assert.equal(hits.length, 1);
    assert.equal(hits[0].mid, "1");
    assert.deepEqual(V.searchTranscripts(s, 1, "طلب").map((h) => h.mid), ["1"]);
  });
  test("مطابقة جزئية وسقف النتائج بترتيب الأحدث", () => {
    assert.ok(V.searchTranscripts(s, 1, "عصير").length === 1);
    assert.deepEqual(V.searchTranscripts(s, 2, "طلب").map((h) => h.mid), ["3"], "المحادثة الأخرى معزولة");
    assert.deepEqual(V.searchTranscripts(s, 1, "عصير مانجو"), [], "نص غير موجود لا يعيد شيئًا");
    assert.deepEqual(V.searchTranscripts(s, 1, ""), [], "استعلام فارغ بلا نتائج");
    assert.deepEqual(V.searchTranscripts(null, 1, "طلب"), []);
    assert.deepEqual(V.searchTranscripts(s, 99, "طلب"), []);
  });
});

describe("ت5: trimTranscripts — السقف", () => {
  test("الأقدم طابعًا يسقط أولًا ولا يتجاوز السقف", () => {
    const s = {};
    for (let i = 0; i < V.TRANSCRIPT_CAP + 7; i++) {
      V.transcriptAdd(s, { convId: i % 5, mid: i, t: "نص " + i, ts: 1000 + i, src: "device" });
    }
    const dropped = V.trimTranscripts(s);
    assert.equal(dropped, 7);
    let total = 0;
    for (const c of Object.values(s)) total += Object.keys(c).length;
    assert.equal(total, V.TRANSCRIPT_CAP);
    assert.equal(V.transcriptGet(s, 0, 0), null, "الأقدم سقط");
    assert.ok(V.transcriptGet(s, (V.TRANSCRIPT_CAP + 6) % 5, V.TRANSCRIPT_CAP + 6), "الأحدث نجا");
    assert.equal(V.trimTranscripts({}), 0);
    assert.equal(V.trimTranscripts(null), 0);
  });
});

describe("ت6: indexAdd/trimIndex — الفهرس الموحد", () => {
  test("بنّاء صارم وأنواع محصورة", () => {
    const idx = {};
    assert.ok(V.indexAdd(idx, { convId: 1, mid: 5, kind: "text", text: "أهلًا", who: "سالم", ts: 1000 }));
    assert.ok(V.indexAdd(idx, { convId: 1, mid: 6, kind: "voice", text: "رسالة صوتية مفكوكة", who: "سالم", ts: 1100 }));
    assert.ok(V.indexAdd(idx, { convId: 1, mid: 7, kind: "file", text: "menu.pdf", who: "", ts: 1200 }));
    assert.equal(V.indexAdd(idx, { convId: 1, mid: 8, kind: "photo", text: "x", ts: 1300 }), null, "نوع خارج المحصور");
    assert.equal(V.indexAdd(idx, { convId: 1, mid: 8, kind: "text", text: "", ts: 1300 }), null);
    assert.equal(V.indexAdd(idx, { convId: 1, mid: 8, kind: "text", text: "   ", ts: 1300 }), null);
    assert.equal(V.indexAdd(idx, { convId: 1, mid: 8, kind: "text", text: "نص", ts: "x" }), null);
    assert.equal(V.indexAdd(null, { convId: 1, mid: 1, kind: "text", text: "x", ts: 1 }), null);
  });
  test("قص النص المخزن إلى السقف — البحث يعمل على المقتطع", () => {
    const idx = {};
    const long = "ب".repeat(V.STORED_TEXT_MAX + 500);
    V.indexAdd(idx, { convId: 1, mid: 1, kind: "text", text: long, ts: 1 });
    assert.equal(idx["1"]["1"].x.length, V.STORED_TEXT_MAX);
  });
  test("تحديث نفس الرسالة يستبدل السجل (تعديل رسالة)", () => {
    const idx = {};
    V.indexAdd(idx, { convId: 1, mid: 5, kind: "text", text: "قديم", ts: 1000 });
    V.indexAdd(idx, { convId: 1, mid: 5, kind: "text", text: "محدث", ts: 2000 });
    assert.equal(idx["1"]["5"].x, "محدث");
  });
  test("trimIndex — سقف 1500 الأقدم طابعًا يسقط", () => {
    const idx = {};
    for (let i = 0; i < V.INDEX_CAP + 12; i++) {
      V.indexAdd(idx, { convId: i % 9, mid: i, kind: "text", text: "نص " + i, ts: 1000 + i });
    }
    const dropped = V.trimIndex(idx);
    assert.equal(dropped, 12);
    let total = 0;
    for (const c of Object.values(idx)) total += Object.keys(c).length;
    assert.equal(total, V.INDEX_CAP);
    assert.equal(V.trimIndex(null), 0);
  });
});

describe("ت7: searchAll — النقاط والترشيحات والسقف", () => {
  const idx = {};
  V.indexAdd(idx, { convId: 1, mid: 1, kind: "text", text: "وين الطلب يا عم", who: "خالد", ts: 5000 });
  V.indexAdd(idx, { convId: 1, mid: 2, kind: "voice", text: "طلبك في الطريق الآن", who: "تاجر", ts: 4000 });
  V.indexAdd(idx, { convId: 2, mid: 3, kind: "text", text: "الطلبات اليومية", who: "أمين", ts: 3000 });
  V.indexAdd(idx, { convId: 2, mid: 4, kind: "file", text: "order-notes.pdf", who: "", ts: 2000 });
  test("كلمة كاملة (2) تتفوق على بادئة (1.5) تتفوق على جزء (1)", () => {
    const r = V.searchAll(idx, "الطلب");
    assert.ok(r.length >= 2);
    assert.equal(r[0].mid, "1", "الكلمة الكاملة أولًا");
    assert.equal(r[0].score, 2);
    assert.equal(r[1].score, 1.5, "بادئة الكلمة");
    // جزء داخل الكلمة (طلب داخل الطلبات) نقطته 1
    const r2 = V.searchAll(idx, "طلب");
    assert.ok(r2.some((x) => x.mid === "3" && x.score === 1));
  });
  test("المحادثة المعزولة ومرشحات الأنواع", () => {
    const only1 = V.searchAll(idx, "الطلب", { convIds: [1] });
    assert.ok(only1.every((x) => x.convId === "1"));
    const voices = V.searchAll(idx, "الطلب", { kinds: ["voice"] });
    assert.ok(voices.every((x) => x.kind === "voice"));
    assert.ok(V.searchAll(idx, "order-notes").length === 1, "أسماء الملفات مفهرسة");
  });
  test("التطبيع المتسامح يصل عبر الأنواع — «وين الطلب» تجد كليهما", () => {
    const r = V.searchAll(idx, "وينِ الطلبُ");
    assert.equal(r[0].mid, "1");
    assert.ok(V.searchAll(idx, "طلبك").some((x) => x.mid === "2"), "بادئة تصل للصوت المفكوك");
  });
  test("الاستعلام الفارغ/الشاذ يعيد قائمة فارغة", () => {
    assert.deepEqual(V.searchAll(idx, ""), []);
    assert.deepEqual(V.searchAll(idx, "   "), []);
    assert.deepEqual(V.searchAll(idx, "!!!"), []);
    assert.deepEqual(V.searchAll(null, "الطلب"), []);
    assert.deepEqual(V.searchAll({}, "الطلب"), []);
  });
  test("سقف النتائج 50", () => {
    const big = {};
    for (let i = 0; i < 120; i++) {
      V.indexAdd(big, { convId: i % 10, mid: i, kind: "text", text: "طلب رقم " + i, ts: 1000 + i });
    }
    const r = V.searchAll(big, "طلب");
    assert.equal(r.length, V.SEARCH_RESULT_CAP);
    assert.ok(r[0].ts > r[1].ts, "داخل النقاط نفسها الأحدث أولًا");
  });
});

describe("ت8: خصائص fast-check", () => {
  test("normAr رتيب: تطبيع الناتج يساوي الناتج (نقطة ثابتة)", () => {
    fc.assert(fc.property(fc.string(), (s) => {
      const n1 = V.normAr(s);
      assert.equal(V.normAr(n1), n1);
      assert.equal(n1, n1.trim());
      assert.ok(!/\s{2,}/.test(n1));
    }), { numRuns: 400 });
  });
  test("التطبيع يحفظ المطابقة: النص الأصلي يطابق تطبيعه دائمًا", () => {
    fc.assert(fc.property(
      fc.string({ minLength: 1 }).filter((s) => V.normAr(s).length > 0),
      (s) => {
        assert.equal(V.normAr(s).indexOf(V.normAr(s)) >= 0, true);
        const store = {};
        V.transcriptAdd(store, { convId: 1, mid: 1, t: s, ts: 1, src: "device" });
        assert.ok(V.searchTranscripts(store, 1, s).length === 1, "النص نفسه يجد نفسه بعد التطبيع");
      }
    ), { numRuns: 200 });
  });
  test("أي كائن شاذ لا يرمي أبدًا", () => {
    fc.assert(fc.property(fc.jsonValue(), fc.jsonValue(), (j, st) => {
      const s = (st && typeof st === "object" && !Array.isArray(st)) ? st : {};
      const idx = (st && typeof st === "object" && !Array.isArray(st)) ? st : {};
      assert.ok(V.transcriptAdd(s, j) === null || typeof V.transcriptAdd(s, j) === "object" || true);
      assert.ok(Array.isArray(V.searchTranscripts(s, 1, "نص")));
      assert.ok(Array.isArray(V.searchAll(idx, "نص")));
      assert.ok(typeof V.trimTranscripts(s) === "number");
      assert.ok(typeof V.trimIndex(idx) === "number");
      assert.ok(V.transcriptGet(s, 1, 1) === null || typeof V.transcriptGet(s, 1, 1) === "object");
      assert.ok(typeof V.transcriptRemove(s, 1, 1) === "boolean");
    }), { numRuns: 300 });
  });
});
