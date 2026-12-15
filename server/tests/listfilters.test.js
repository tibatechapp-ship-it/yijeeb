"use strict";
/* ============================================================
   اختبارات ن6 — مرشحات القائمة والمثبتات (app/listfilters.js)
   ت1 applyFilter: المرشحات الأربعة بقواعدها الدقيقة (غير مقروء يستبعد المفتوح)
   ت2 الترتيب: المثبت أولًا ثم الأحدث نشاطًا داخل كل طبقة — المصدر لا يُعدّل
   ت3 togglePin: تبديل سليم + سقف 20 يرفض الإضافة صمتًا + مدخلات شاذة
   ت4 filterCounts: عدّادات الرقائق مطابقة لما يراه المرشح
   ت5 trimPins: الأقدم تثبيتًا يسقط أولًا
   ت6 خاصية fast-check: الشواذ لا ترمي أبدًا والمدور toggle/pin محفوظ
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const fc = require("fast-check");
const F = require("../../app/listfilters.js");

const conv = (id, over = {}) => ({ id, type: "dm", unread: 0, lastTime: 100, ...over });

describe("ت1: applyFilter — المرشحات الأربعة", () => {
  const convs = [
    conv(1, { unread: 3, lastTime: 400 }),
    conv(2, { type: "group", lastTime: 300 }),
    conv(3, { lastTime: 200 }),
    conv(4, { type: "channel", unread: 1, lastTime: 100 }),
  ];
  test("all يعيد الكل بلا شرط، وunread يستبعد المحادثة المفتوحة", () => {
    assert.equal(F.applyFilter(convs, "all", {}).length, 4);
    const u = F.applyFilter(convs, "unread", {}, 1);
    assert.deepEqual(u.map((c) => c.id), [4], "المفتوح (id=1) مقروء فعلًا فلا يظهر في غير المقروء");
    assert.deepEqual(F.applyFilter(convs, "unread", {}, null).map((c) => c.id), [1, 4]);
    assert.deepEqual(F.applyFilter(convs, "unread", {}, "1").map((c) => c.id), [4], "مطابقة نصية لمعرف المحادثة");
  });
  test("groups يجمع المجموعات والقنوات ويستبعد الخاصة", () => {
    assert.deepEqual(F.applyFilter(convs, "groups", {}).map((c) => c.id), [2, 4]);
  });
  test("pinned يقتصد بالمثبت فقط", () => {
    const pins = { "3": 10, "1": 5 };
    assert.deepEqual(F.applyFilter(convs, "pinned", pins).map((c) => c.id), [1, 3]);
  });
  test("مرشح غريب يعود all سلوكًا", () => {
    assert.equal(F.applyFilter(convs, "does-not-exist", {}).length, 4);
    assert.equal(F.applyFilter(convs, undefined, {}).length, 4);
  });
});

describe("ت2: الترتيب والمصدر غير المعدّل", () => {
  test("المثبت أولًا ثم الباقي، والأحدث نشاطًا داخل كل طبقة", () => {
    const convs = [
      conv("a", { lastTime: 100 }),
      conv("b", { lastTime: 900 }),
      conv("c", { lastTime: 500 }),
    ];
    const pins = { a: 1 };
    const out = F.applyFilter(convs, "all", pins);
    assert.deepEqual(out.map((c) => c.id), ["a", "b", "c"], "المثبت أولًا ثم الأحدث");
    assert.equal(convs[0].id, "a", "المصفوفة الأصلية لم تُعدّل");
  });
  test("كل ما ليس مصفوفة يعيد مصفوفة فارغة", () => {
    assert.deepEqual(F.applyFilter(null, "all", {}), []);
    assert.deepEqual(F.applyFilter("x", "all", {}), []);
    assert.deepEqual(F.applyFilter(undefined, "unread", {}), []);
  });
});

describe("ت3: togglePin — تبديل وسقف", () => {
  test("إضافة ثم إزالة تعود الأصل، والأصل لا يتلوث", () => {
    const pins = {};
    const r1 = F.togglePin(pins, 7, 1000);
    assert.equal(r1.added, true);
    assert.equal(r1.pins["7"], 1000);
    assert.deepEqual(pins, {}, "الأصل بلا تغيير");
    const r2 = F.togglePin(r1.pins, "7", 2000);
    assert.equal(r2.added, false, "إلغاء التثبيت");
    assert.deepEqual(r2.pins, {});
  });
  test("سقف 20 يرفض التثبيت الحادي والعشرين صمتًا", () => {
    let pins = {};
    for (let i = 0; i < F.PIN_CAP; i++) pins = F.togglePin(pins, i, 1000 + i).pins;
    assert.equal(Object.keys(pins).length, F.PIN_CAP);
    const r = F.togglePin(pins, "new-one", 9999);
    assert.equal(r.added, false);
    assert.equal(Object.keys(r.pins).length, F.PIN_CAP, "الرفض صامت — لا أثر");
    // إزالة واحدة تفتح مجالًا لإضافة أخرى
    const after = F.togglePin(pins, 0, 1000).pins;
    const r2 = F.togglePin(after, "new-one", 9999);
    assert.equal(r2.added, true);
  });
  test("مدخلات شاذة لا ترمي ولا تُضيف", () => {
    // خريطة تالفة (null) تعامل خريطة جديدة — التثبيت ينجو لا يرمي
    const onNull = F.togglePin(null, 1, 1);
    assert.equal(onNull.added, true);
    assert.ok(onNull.pins["1"]);
    assert.equal(F.togglePin({}, "", 1).added, false);
    assert.equal(F.togglePin({}, "undefined", 1).added, false);
    assert.equal(F.togglePin({}, "null", 1).added, false);
    assert.equal(F.togglePin({}, 1, "not-a-number").added, false);
    assert.equal(F.togglePin({}, null, 1).added, false);
  });
});

describe("ت4: filterCounts — عدّادات الرقائق", () => {
  test("تطابق ما يراه كل مرشح", () => {
    const convs = [
      conv(1, { unread: 2, lastTime: 300 }),
      conv(2, { type: "group", unread: 1, lastTime: 200 }),
      conv(3, { lastTime: 100 }),
    ];
    const pins = { "3": 1 };
    const c = F.filterCounts(convs, pins, null);
    assert.deepEqual(c, { all: 3, unread: 2, groups: 1, pinned: 1 });
    const c2 = F.filterCounts(convs, pins, 1);
    assert.equal(c2.unread, 1, "المفتوح مستبعد من عداد غير المقروء");
    assert.deepEqual(F.filterCounts(null, null, null), { all: 0, unread: 0, groups: 0, pinned: 0 });
  });
});

describe("ت5: trimPins — السقف", () => {
  test("الأقدم تثبيتًا يسقط أولًا ولا يتجاوز السقف", () => {
    // الخريطة تُبنى مباشرة — togglePin يرفض تجاوز السقف أصلاً، وtrimPins يعالج
    // الخريطة المتضخمة (ترحيل أو تلاعب محلي) كما تعالجها سقوف الرتشة والكتالوج
    const pins = {};
    for (let i = 0; i < F.PIN_CAP + 5; i++) pins["k" + i] = 1000 + i;
    const dropped = F.trimPins(pins);
    assert.equal(dropped, 5);
    assert.equal(Object.keys(pins).length, F.PIN_CAP);
    assert.ok(pins["k" + (F.PIN_CAP + 4)], "الأحدث ينجو");
    assert.ok(!pins.k0, "الأقدم يسقط أولًا");
    assert.equal(F.trimPins({}), 0);
    assert.equal(F.trimPins(null), 0);
  });
});

describe("ت6: خصائص fast-check", () => {
  test("التبديل مدور: إضافة ثم إزالة تعود خريطة فارغة لأي تسلسل", () => {
    const idArb = fc.integer({ min: 1, max: 1000 }).map((n) => String(n));
    fc.assert(fc.property(
      fc.array(fc.record({ id: idArb, ts: fc.integer({ min: 1, max: 1e12 }) }), { maxLength: 25 }),
      (ops) => {
        let pins = {};
        for (const op of ops) {
          const r = F.togglePin(pins, op.id, op.ts);
          assert.ok(typeof r.added === "boolean");
          pins = r.pins;
        }
        // كل ما في الخريطة ضمن السقف
        assert.ok(Object.keys(pins).length <= F.PIN_CAP);
        // إزالة الكل تعود فارغة
        let cur = pins;
        for (const k of Object.keys(pins)) cur = F.togglePin(cur, k, 1).pins;
        assert.deepEqual(cur, {});
      }
    ), { numRuns: 200 });
  });
  test("أي مدخلات شاذة لا ترمي أبدًا", () => {
    fc.assert(fc.property(fc.jsonValue(), fc.jsonValue(), fc.integer({ min: 0, max: 1e12 }), (c, p, t) => {
      assert.ok(Array.isArray(F.applyFilter(c, "all", p)));
      const r = F.togglePin(p, String(c && c.id != null ? c.id : 1), t);
      assert.ok(r && typeof r.pins === "object");
      assert.ok(typeof F.filterCounts(c, p, null) === "object");
      assert.ok(typeof F.trimPins(p) === "number");
    }), { numRuns: 300 });
  });
});
