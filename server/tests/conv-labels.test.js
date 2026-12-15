"use strict";
/* ============================================================
   اختبارات ن5 — تسميات المحادثات المحلية المشفرة (app/conv-labels.js)
   ت1 setLabel: وضع/تبديل/إزالة + رفض القيم الغريبة + سقف 200
   ت2 labelFor: قراءة متسامحة لا ترمي والتالف كأنه غير موجود
   ت3 counts: عدّادات التسميات الثلاث
   ت4 trimLabels: الأقدم تسميةً يسقط أولًا
   ت5 النقاء: الخريطة الأصلية لا تُتلويث (إسناد خالص)
   ت6 خاصية fast-check: الشواذ لا ترمي أبدًا والدورة set/remove محفوظة
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const fc = require("fast-check");
const L = require("../../app/conv-labels.js");

describe("ت1: setLabel — وضع وتبديل وإزالة", () => {
  test("وضع تسمية ثم تبديلها ثم إزالتها — الدورة كاملة", () => {
    let map = {};
    const r1 = L.setLabel(map, "c1", "new", 1000);
    assert.equal(r1.set, true);
    assert.deepEqual(r1.labels.c1, { l: "new", ts: 1000 });
    const r2 = L.setLabel(r1.labels, "c1", "prep", 2000);
    assert.equal(r2.labels.c1.l, "prep", "التبديل يستبدل التسمية");
    const r3 = L.setLabel(r2.labels, "c1", null, 3000);
    assert.equal(r3.set, true);
    assert.ok(!("c1" in r3.labels), "الإزالة تحذف المدخل");
    // إزالة ما ليس موجودًا: لا تغيير ولا ادعاء نجاح
    const r4 = L.setLabel({}, "c9", null, 1);
    assert.equal(r4.set, false);
    assert.equal(Object.keys(r4.labels).length, 0, "خريطة فارغة بلا نموذج أولي");
  });
  test("القيم الغريبة ترفض — لا تسمية مصنوعة ولا ts فاسد", () => {
    const bad = ["bogus", "", 0, 42, {}, [], "NEW", undefined];
    for (const b of bad) assert.equal(L.setLabel({}, "c1", b, 1000).set, false, String(b));
    assert.equal(L.setLabel({}, "c1", "new", "not-ts").set, false);
    assert.equal(L.setLabel({}, "c1", "new", NaN).set, false);
    assert.equal(L.setLabel({}, "c1", "new", Infinity).set, false);
  });
  test("معرفات شاذة ترفض بلا رمي (نمط togglePin)", () => {
    for (const id of ["", "undefined", "null", null, undefined]) {
      assert.equal(L.setLabel({}, id, "new", 1000).set, false, String(id));
    }
  });
  test("سقف 200 يرفض الإضافة الحادية والعشرين صمتًا والإزالة تبقى مفتوحة", () => {
    let map = {};
    for (let i = 0; i < L.LABEL_CAP; i++) map = L.setLabel(map, "c" + i, "new", 1000 + i).labels;
    const full = Object.keys(map).length;
    assert.equal(full, L.LABEL_CAP);
    const r = L.setLabel(map, "new-one", "prep", 9999);
    assert.equal(r.set, false);
    assert.equal(Object.keys(r.labels).length, L.LABEL_CAP);
    // إزالة واحدة تفتح مجالًا
    const after = L.setLabel(map, "c0", null, 1).labels;
    assert.equal(L.setLabel(after, "new-one", "prep", 9999).set, true);
  });
});

describe("ت2: labelFor — قراءة متسامحة", () => {
  test("المدخل السليم يعود والتالف كأنه غير موجود", () => {
    const map = { c1: { l: "done", ts: 5 }, c2: { l: "bogus", ts: 5 }, c3: { l: "new" }, c4: "garbage", c5: null };
    assert.deepEqual(L.labelFor(map, "c1"), { l: "done", ts: 5 });
    assert.equal(L.labelFor(map, "c2"), null, "تسمية غريبة ترفض");
    assert.equal(L.labelFor(map, "c3"), null, "بدون ts ترفض");
    assert.equal(L.labelFor(map, "c4"), null);
    assert.equal(L.labelFor(map, "c5"), null);
    assert.equal(L.labelFor(map, "c99"), null);
    assert.equal(L.labelFor(null, "c1"), null);
    assert.equal(L.labelFor([], "c1"), null);
    assert.equal(L.labelFor(map, ""), null);
  });
});

describe("ت3: counts — عدّادات التسميات", () => {
  test("الثلاث + الإجمالي، والتالف لا يُعد", () => {
    const map = {
      a: { l: "new", ts: 1 }, b: { l: "new", ts: 2 },
      c: { l: "prep", ts: 3 }, d: { l: "done", ts: 4 },
      e: { l: "bogus", ts: 5 },
    };
    assert.deepEqual(L.counts(map), { new: 2, prep: 1, done: 1, total: 4 });
    assert.deepEqual(L.counts(null), { new: 0, prep: 0, done: 0, total: 0 });
    assert.deepEqual(L.counts([]), { new: 0, prep: 0, done: 0, total: 0 });
  });
});

describe("ت4: trimLabels — السقف", () => {
  test("الأقدم تسميةً يسقط أولًا ولا يتجاوز السقف", () => {
    const map = {};
    for (let i = 0; i < L.LABEL_CAP + 7; i++) map["k" + i] = { l: "new", ts: 1000 + i };
    const dropped = L.trimLabels(map);
    assert.equal(dropped, 7);
    assert.equal(Object.keys(map).length, L.LABEL_CAP);
    assert.ok(!map.k0, "الأقدم سقط");
    assert.ok(map["k" + (L.LABEL_CAP + 6)], "الأحدث نجا");
    assert.equal(L.trimLabels({}), 0);
    assert.equal(L.trimLabels(null), 0);
    assert.equal(L.trimLabels([1, 2]), 0);
  });
});

describe("ت5: النقاء — الأصل لا يُتلويث", () => {
  test("setLabel يعيد خريطة جديدة والمصدر ثابت", () => {
    const src = { c1: { l: "new", ts: 1 } };
    const snapshot = JSON.stringify(src);
    const r1 = L.setLabel(src, "c2", "prep", 2);
    assert.equal(JSON.stringify(src), snapshot, "المصدر لم يتغير بعد الإضافة");
    L.setLabel(r1.labels, "c1", null, 3);
    assert.equal(JSON.stringify(src), snapshot, "المصدر لم يتغير بعد الإزالة");
    L.trimLabels(src);
    assert.equal(JSON.stringify(src), snapshot, "trimLabels على نسخة أخرى فقط");
  });
});

describe("ت6: خصائص fast-check", () => {
  test("دورة set/remove لأي تسلسل لا تتجاوز السقف ولا ترمي", () => {
    const idArb = fc.integer({ min: 1, max: 500 }).map((n) => "c" + n);
    const lblArb = fc.constantFrom(...L.CONVO_LABELS);
    fc.assert(fc.property(
      fc.array(fc.record({ id: idArb, l: lblArb, ts: fc.integer({ min: 1, max: 1e12 }) }), { maxLength: 30 }),
      (ops) => {
        let map = {};
        for (const op of ops) {
          const r = L.setLabel(map, op.id, op.l, op.ts);
          assert.ok(typeof r.set === "boolean");
          map = r.labels;
        }
        assert.ok(Object.keys(map).length <= L.LABEL_CAP);
        for (const k of Object.keys(map)) map = L.setLabel(map, k, null, 1).labels;
        assert.equal(Object.keys(map).length, 0, "إزالة الكل تعود فارغة");
      }
    ), { numRuns: 200 });
  });
  test("أي مدخلات شاذة لا ترمي أبدًا", () => {
    fc.assert(fc.property(fc.jsonValue(), fc.jsonValue(), fc.jsonValue(), (m, c, l) => {
      const r = L.setLabel(m, c, l, 1234);
      assert.ok(r && typeof r.labels === "object");
      assert.ok(L.labelFor(m, c) === null || typeof L.labelFor(m, c) === "object");
      assert.ok(typeof L.counts(m) === "object");
      assert.ok(typeof L.trimLabels(m) === "number");
      if (l === null) assert.equal(r.set, false, "الإزالة لا تعيد set=true إلا على مدخل حقيقي");
    }), { numRuns: 300 });
  });
});

// جولة 2026-12-16 — درس fast-check: "valueOf" in {} صحيح عبر سلسلة النموذج الأولي
// فكانت الإزالة تدّعي نجاحها على مدخل غير موجود، و"__proto__" كمفتاح يفسد الخريطة
describe("تحصين فئة النموذج الأولي (جولة 2026-12-16)", () => {
  test("إزالة معرف موروث تعود set=false بلا ادعاء نجاح", () => {
    const r = L.setLabel({}, "valueOf", null, 1234);
    assert.equal(r.set, false, "valueOf موروث لا مدخل فعلي");
    const r2 = L.setLabel({}, "constructor", null, 1234);
    assert.equal(r2.set, false);
    assert.deepEqual(Object.keys(r.labels), []);
  });
  test("مفاتيح النموذج الأولي تعمل كمفاتيح عادية: إضافة وقراءة وعدّ واقتصاص", () => {
    let map = {};
    for (const k of ["valueOf", "__proto__", "constructor", "hasOwnProperty"]) {
      map = L.setLabel(map, k, "new", 1000).labels;
    }
    assert.equal(Object.keys(map).length, 4, "الأربعة مدخلات ملكية — لا فساد");
    assert.equal(L.counts(map).total, 4);
    assert.deepEqual(L.labelFor(map, "__proto__"), { l: "new", ts: 1000 });
    const removed = L.setLabel(map, "__proto__", null, 1);
    assert.equal(removed.set, true);
    assert.equal(L.counts(removed.labels).total, 3);
  });
  test("خريطة JSON بمدخل __proto__ ملكي تُقرأ سليمة ولا تلوث الكائن", () => {
    const map = JSON.parse('{"__proto__": {"l": "prep", "ts": 5}}');
    assert.ok(Object.prototype.hasOwnProperty.call(map, "__proto__"));
    assert.deepEqual(L.labelFor(map, "__proto__"), { l: "prep", ts: 5 });
    assert.equal(map.polluted, undefined);
  });
});
