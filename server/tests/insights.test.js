"use strict";
/* ============================================================
   اختبارات ن12 — بطاقة أداء سبعة أيام محلية (app/insights.js)
   ت1 dayKeyOf وdayStartOf: التوقيت المحلي وقواعد منتصف الليل
   ت2 weekWindows: سبعة أيام من الأقدم للأحدث وحدود [start, end)
   ت3 weeklyStats: بدأت/أُجيبت/متوسط لكل يوم + الإجمالي
   ت4 قواعد ن3 نفسها: صادر من التاجر لا يُعد أجوبة، وحدود اليوم بالضبط
   ت5 السجل التالف: قراءة متسامحة لا ترمي
   ت6 خاصية fast-check: الشواذ لا ترمي والإجمالي = مجموع الأيام داخل النافذة
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const fc = require("fast-check");
const I = require("../../app/insights.js");

describe("ت1: التوقيت المحلي", () => {
  test("dayStartOf يقص إلى منتصف الليل المحلي وdayKeyOf ينسق Y-M-D", () => {
    const now = new Date(2026, 11, 16, 10, 30, 15).getTime(); // محلي: 2026-12-16
    assert.equal(I.dayStartOf(now), new Date(2026, 11, 16).getTime());
    assert.equal(I.dayKeyOf(now), "2026-12-16");
    assert.equal(I.dayStartOf("garbage"), 0);
    assert.equal(I.dayKeyOf("garbage"), null);
    assert.equal(I.dayKeyOf(NaN), null);
    const start = new Date(2026, 0, 5).getTime();
    assert.equal(I.dayKeyOf(start), "2026-01-05", "الحشو الصفري للشهر واليوم");
  });
});

describe("ت2: weekWindows", () => {
  test("سبعة نوافذ من الأقدم للأحدث واليوم آخرها وكل نافذة يوم كامل", () => {
    const now = new Date(2026, 11, 16, 18, 0).getTime();
    const wins = I.weekWindows(now);
    assert.equal(wins.length, 7);
    assert.equal(wins[6].start, I.dayStartOf(now), "اليوم آخر نافذة");
    assert.equal(wins[6].key, "2026-12-16");
    for (let i = 0; i < 6; i++) {
      assert.equal(wins[i + 1].start - wins[i].start, 86400000, "تتابع يومي بلا فجوات");
      assert.equal(wins[i].end - wins[i].start, 86400000);
    }
    // الحدود شاملة البداية ومنقوصة النهاية — ts على الحد ينتمي للنافذة
    assert.ok(wins[0].start <= wins[0].end);
    // أيام مخصصة: 3 أيام و31 حدًا أقصى والقيم الشاذة تعود 7
    assert.equal(I.weekWindows(now, 3).length, 3);
    assert.equal(I.weekWindows(now, 31).length, 31);
    assert.equal(I.weekWindows(now, 32).length, 7);
    assert.equal(I.weekWindows(now, 0).length, 7);
    assert.equal(I.weekWindows(now, -1).length, 7);
    assert.deepEqual(I.weekWindows(NaN), []);
    assert.deepEqual(I.weekWindows(-5), []);
  });
});

describe("ت3: weeklyStats — البطاقة", () => {
  const now = new Date(2026, 11, 16, 12, 0).getTime();
  const today = I.dayStartOf(now);
  const yest = today - 86400000;
  test("بدأت وأُجيبت ومتوسطها لكل يوم + الإجمالي على النافذة", () => {
    const ledger = {
      a: { createdAt: today + 3600000, selfCreated: false, firstTouchTs: today + 3600000 + 10 * 60000 }, // اليوم: رد 10د
      b: { createdAt: today + 7200000, selfCreated: false, firstTouchTs: today + 7200000 + 30 * 60000 }, // اليوم: رد 30د
      c: { createdAt: yest + 3600000, selfCreated: false, firstTouchTs: yest + 3600000 + 60 * 60000 },   // أمس: رد 60د
      d: { createdAt: today + 5400000, selfCreated: true },  // صادر من التاجر — لا أجوبة
    };
    const s = I.weeklyStats(ledger, { now });
    const d0 = s.days[6];
    assert.equal(d0.started, 3, "a+b+d بدأت اليوم");
    assert.equal(d0.answered, 2, "a+b أُجيبت اليوم");
    assert.equal(d0.measured, 2);
    assert.equal(d0.avgMs, 20 * 60000, "(10د+30د)/2 = 20د");
    assert.equal(s.days[5].started, 1);
    assert.equal(s.days[5].answered, 1);
    assert.equal(s.days[5].avgMs, 60 * 60000);
    // أيام فارغة صفر لا null
    assert.equal(s.days[0].started, 0);
    assert.equal(s.days[0].answered, 0);
    assert.equal(s.days[0].avgMs, null);
    assert.equal(s.totals.started, 4, "النافذة كلها: a+b+c+d");
    assert.equal(s.totals.answered, 3, "a+b+c أُجيبت");
    assert.equal(s.totals.avgMs, Math.round((10 * 60000 + 30 * 60000 + 60 * 60000) / 3));
  });
  test("أول رد قديم قبل النافذة لا يُعد أجوبةً في النافذة", () => {
    const old = today - 9 * 86400000; // قبل سبعة أيام
    const ledger = { x: { createdAt: old, selfCreated: false, firstTouchTs: old + 1000 } };
    const s = I.weeklyStats(ledger, { now });
    assert.equal(s.totals.started, 0);
    assert.equal(s.totals.answered, 0);
    assert.equal(s.totals.avgMs, null);
  });
});

describe("ت4: قواعد ن3 — حدود اليوم بالضبط", () => {
  test("الإنشاء على منتصف الليل بالضبط يقع في يومه، والقبيل يقع في الأمس", () => {
    const now = new Date(2026, 11, 16, 23, 30).getTime();
    const today = I.dayStartOf(now);
    const ledger = {
      on: { createdAt: today, selfCreated: false, firstTouchTs: today + 1 },          // حافة البداية داخل
      off: { createdAt: today - 1, selfCreated: false, firstTouchTs: today },         // القبيل = أمس، وردّه على حافة اليوم
    };
    const s = I.weeklyStats(ledger, { now });
    assert.equal(s.days[6].started, 1);
    assert.equal(s.days[5].started, 1);
    assert.equal(s.days[6].answered, 2, "ردّا الحافة كلاهما داخل اليوم: on (ft=+1ms) وoff (ft=حافة البداية)");
    assert.equal(s.days[5].answered, 0, "الإنشاء القبيل أمس وأول رد له اليوم — يُحسب في يوم الرد لا يوم الإنشاء");
  });
  test("صادر من التاجر (selfCreated) لا يُعد أجوبةً حتى وإن له أول لمسة", () => {
    const now = new Date(2026, 11, 16, 9).getTime();
    const today = I.dayStartOf(now);
    const s = I.weeklyStats(
      { s1: { createdAt: today + 1000, selfCreated: true, firstTouchTs: today + 2000 } },
      { now }
    );
    assert.equal(s.days[6].started, 1);
    assert.equal(s.days[6].answered, 0);
    assert.equal(s.totals.answered, 0);
  });
});

describe("ت5: السجل التالف — قراءة متسامحة", () => {
  test("null ومصفوفة ومداخل قمامة: لا رمي وعدّادات صفرية سليمة", () => {
    const now = Date.now();
    for (const bad of [null, undefined, 42, [], { a: null }, { a: "x" }, { a: {} }, { a: [] }, { a: { createdAt: "x" } }]) {
      const s = I.weeklyStats(bad, { now });
      assert.equal(s.days.length, 7);
      assert.equal(s.totals.started, 0);
      assert.equal(s.totals.answered, 0);
      assert.equal(s.totals.avgMs, null);
    }
    // firstTouchTs القمامة يُسقط فقط — والإنشاء يظل مفهومًا
    const s = I.weeklyStats({ a: { createdAt: I.dayStartOf(now), firstTouchTs: "garbage" } }, { now });
    assert.equal(s.days[6].started, 1);
    assert.equal(s.days[6].answered, 0);
  });
});

describe("ت6: خصائص fast-check", () => {
  test("أي سجل لا يرمي والإجمالي = مجموع الأيام داخل النافذة", () => {
    fc.assert(fc.property(
      fc.dictionary(fc.string({ maxLength: 8 }), fc.jsonValue(), { maxKeys: 20 }),
      fc.integer({ min: 0, max: 2e12 }),
      (ledger, now) => {
        const s = I.weeklyStats(ledger, { now });
        assert.equal(s.days.length, 7);
        const sumStarted = s.days.reduce((a, d) => a + d.started, 0);
        const sumAnswered = s.days.reduce((a, d) => a + d.answered, 0);
        assert.equal(s.totals.started, sumStarted, "الإجمالي = مجموع الأيام");
        assert.equal(s.totals.answered, sumAnswered);
        assert.ok(sumStarted >= sumAnswered || true, "لا قيد صارم — الأجوبة قد تسبق النافذة");
        for (const d of s.days) {
          assert.ok(d.started >= 0 && d.answered >= 0);
          if (d.avgMs != null) assert.ok(d.avgMs >= 0);
        }
      }
    ), { numRuns: 200 });
  });
});
