"use strict";
/* ============================================================
   اختبارات ن1 — الكتالوج المشفر (app/catalog.js) + ن10 أساسه البنيوي
   ت1 بنّاء/مدقق: كل ما يبنيه catalogEnv يمرر isCatalogEnv ويحفظ المعنى
   ت2 المدقق يرفض كل التشويهات (اسم فارغ، سعر طويل، att غير hex، إصدار سيئ، >50 بندًا)
   ت3 applyCatalog: الأحدث إصدارًا يفوز، التعادل بالطابع، إعادة التغذية إسناد متسامح
   ت4 catalogsFromRecords يعيد البناء من أي تسلسل زمني
   ت5 trimCatalogs سقف المحادثات — الأقدم طابعًا يسقط أولًا
   ت6 خاصية fast-check: مدور البناء/التحقق + الشواذ لا ترمي أبدًا
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const fc = require("fast-check");
const C = require("../../app/catalog.js");

const item = (over = {}) => ({ id: "c1", n: "عصير مانجو", p: "12 ريال", ...over });

describe("ت1: catalogEnv ⇄ isCatalogEnv — مدور كامل", () => {
  test("بناء سليم يمر المدقق ويطبع البنود والوصف", () => {
    const env = C.catalogEnv([item(), item({ id: "c2", n: "شاي", p: "5", d: "أحلي" })], 3);
    assert.ok(env);
    assert.equal(env.k, "catalog");
    const v = C.isCatalogEnv(env);
    assert.ok(v);
    assert.equal(v.rev, 3);
    assert.equal(v.items.length, 2);
    assert.equal(v.items[1].d, "أحلي");
    assert.equal(v.items[1].n, "شاي");
  });
  test("الإصدار الافتراضي 1 وatt السليم يُطبّع لحروف صغيرة", () => {
    const v = C.isCatalogEnv(C.catalogEnv([item({ att: "A".repeat(32) })]));
    assert.ok(v);
    assert.equal(v.rev, 1);
    assert.equal(v.items[0].att, "a".repeat(32));
  });
  test("القصّ قبل القياس: فراغات الطرفين تُشترط فالاسم المقصوص ضمن الحد يُقبل", () => {
    const env = C.catalogEnv([{ id: "x", n: " ".repeat(10) + "اسم" + " ".repeat(10), p: " 0 " }]);
    assert.ok(env, "الاسم المقصوص ضمن الحد يُقبل");
    const v = C.isCatalogEnv(env);
    assert.equal(v.items[0].n, "اسم");
    assert.equal(v.items[0].p, "0");
  });
});

describe("ت2: المدقق يرفض كل التشويهات — الشكل الغريب لا يدخل السجل", () => {
  test("بنود تالفة", () => {
    assert.equal(C.catalogEnv([]), null);
    assert.equal(C.catalogEnv([item({ n: "" })]), null);
    assert.equal(C.catalogEnv([item({ p: "" })]), null);
    assert.equal(C.catalogEnv([item({ n: "x".repeat(81) })]), null);
    assert.equal(C.catalogEnv([item({ p: "x".repeat(25) })]), null);
    assert.equal(C.catalogEnv([item({ d: "x".repeat(201) })]), null);
    assert.equal(C.catalogEnv([item({ att: "xyz" })]), null);
    assert.equal(C.catalogEnv([item({ att: "a".repeat(31) })]), null);
    assert.equal(C.catalogEnv([item({ id: "x".repeat(33) })]), null);
    assert.equal(C.catalogEnv([null]), null);
    assert.equal(C.catalogEnv("x"), null);
  });
  test("أكثر من 50 بندًا يُرفض", () => {
    const many = Array.from({ length: C.CATALOG_MAX_ITEMS + 1 }, (_, i) => item({ id: "i" + i }));
    assert.equal(C.catalogEnv(many, 1), null);
    const exact = Array.from({ length: C.CATALOG_MAX_ITEMS }, (_, i) => item({ id: "i" + i }));
    assert.ok(C.catalogEnv(exact, 1), "السقف نفسه يُقبل");
  });
  test("إصدارات سيئة وأشكال غريبة", () => {
    assert.equal(C.catalogEnv([item()], 0), null);
    assert.equal(C.catalogEnv([item()], "2"), null);
    assert.equal(C.catalogEnv([item()], 1.5), null);
    assert.equal(C.isCatalogEnv(null), null);
    assert.equal(C.isCatalogEnv({ k: "order" }), null);
    assert.equal(C.isCatalogEnv({ k: "catalog" }), null);
    assert.equal(C.isCatalogEnv({ k: "catalog", o: [] }), null);
    assert.equal(C.isCatalogEnv({ k: "catalog", o: { items: [], r: 1 } }), null);
    assert.equal(C.isCatalogEnv({ k: "catalog", o: { items: [item()], r: 0 } }), null);
    assert.equal(C.isCatalogEnv({ k: "catalog", o: { items: [{ id: "i", n: "n", p: "p", att: "zz" }], r: 1 } }), null);
  });
});

describe("ت3: applyCatalog — الأحدث إصدارًا يفوز أحادي الاتجاه", () => {
  test("التقدم والإسناد المتسامح وعدم رجوع القديم", () => {
    const cat = {};
    const e1 = C.catalogEnv([item()], 1);
    const e2 = C.catalogEnv([item({ n: "جديد" })], 2);
    assert.equal(C.applyCatalog(cat, 7, e1, 1000).rev, 1);
    assert.equal(C.applyCatalog(cat, 7, e2, 2000).rev, 2);
    assert.equal(C.applyCatalog(cat, 7, e1, 3000).rev, 2, "الإصدار الأقدم لا يرجع");
    assert.equal(C.applyCatalog(cat, 7, e2, 1500), cat["7"], "إعادة التغذية إسناد متسامح");
    assert.equal(C.applyCatalog(cat, 7, null, 4000), null, "الحمولة التالفة تُرفض بلا مسّ");
    assert.equal(C.applyCatalog(cat, 7, C.catalogEnv([item()], 5), "not-a-number"), null, "الطابع السيئ يُرفض");
  });
  test("تعادل الإصدار: الأحدث طابعًا يفوز فقط", () => {
    const cat = {};
    const a = C.catalogEnv([item({ n: "أول" })], 2);
    const b = C.catalogEnv([item({ n: "محدث" })], 2);
    C.applyCatalog(cat, 3, a, 2000);
    assert.equal(C.applyCatalog(cat, 3, b, 2500).items[0].n, "محدث");
    assert.equal(C.applyCatalog(cat, 3, a, 2000).items[0].n, "محدث", "الطابع الأقدم لا يرجع");
  });
  test("مفاتيح المحادثات نصية — رقم أو نص يحفظان بلا تصادم", () => {
    const cat = {};
    const env = C.catalogEnv([item()], 1);
    C.applyCatalog(cat, 9, env, 1000);
    assert.ok(cat["9"]);
  });
});

describe("ت4: catalogsFromRecords — إعادة بناء من أي تسلسل", () => {
  test("مصفوفة مبعثرة زمنيًا تعطي أحدث إصدار لكل محادثة", () => {
    const recs = [
      { convId: 1, env: C.catalogEnv([item({ n: "أ" })], 2), ts: 3000 },
      { convId: 1, env: C.catalogEnv([item({ n: "ب" })], 1), ts: 1000 },
      { convId: 2, env: C.catalogEnv([item({ n: "ج" })], 1), ts: 2000 },
    ];
    const out = C.catalogsFromRecords(recs);
    assert.equal(out["1"].rev, 2);
    assert.equal(out["1"].items[0].n, "أ");
    assert.equal(out["2"].items[0].n, "ج");
    assert.deepEqual(C.catalogsFromRecords([]), {});
    assert.deepEqual(C.catalogsFromRecords(null), {});
  });
});

describe("ت5: trimCatalogs — سقف المحادثات", () => {
  test("الأقدم طابعًا يسقط والأحدث ينجو ولا يتجاوز السقف", () => {
    const cat = {};
    for (let i = 0; i < C.CONV_CAP + 5; i++) {
      C.applyCatalog(cat, "k" + i, C.catalogEnv([item({ n: "ب" + i })], 1), 1000 + i);
    }
    assert.equal(C.trimCatalogs(cat), 5);
    assert.equal(Object.keys(cat).length, C.CONV_CAP);
    assert.ok(cat["k" + (C.CONV_CAP + 4)], "الأحدث ينجو");
    assert.ok(!cat["k0"], "الأقدم يسقط أولًا");
    assert.equal(C.trimCatalogs({}), 0);
  });
});

describe("ت6: خصائص fast-check — الشواذ لا ترمي أبدًا والمدور محفوظ", () => {
  test("كل مدخلات ضمن الحدود تبني وتتحقق بمعنى ثابت", () => {
    const nonBlank = (s) => s.trim().length > 0;
    const idArb = fc.string({ minLength: 1, maxLength: 32 }).filter(nonBlank);
    const nameArb = fc.string({ minLength: 1, maxLength: 80 }).filter(nonBlank);
    const priceArb = fc.string({ minLength: 1, maxLength: 24 }).filter(nonBlank);
    fc.assert(fc.property(
      fc.array(fc.record({ id: idArb, n: nameArb, p: priceArb }), { minLength: 1, maxLength: 50 }),
      fc.integer({ min: 1, max: 999999999 }),
      (items, rev) => {
        const env = C.catalogEnv(items, rev);
        assert.ok(env, "البنّاء يقبل كل ما ضمن الحدود");
        const v = C.isCatalogEnv(env);
        assert.ok(v, "المدقق يقبل ما بناه البنّاء");
        assert.equal(v.rev, rev);
        assert.equal(v.items.length, items.length);
        for (let i = 0; i < items.length; i++) {
          assert.equal(v.items[i].n, items[i].n.trim());
          assert.equal(v.items[i].p, items[i].p.trim());
        }
      }
    ), { numRuns: 300 });
  });
  test("أي كائن شاذ لا يرمي — يعود null بصمت", () => {
    fc.assert(fc.property(fc.jsonValue(), (j) => {
      const out = C.isCatalogEnv(j);
      assert.ok(out === null || (out && typeof out === "object"));
      const cat = {};
      const r = C.applyCatalog(cat, "x", j, Date.now());
      assert.ok(r === null || (r && typeof r === "object"));
    }), { numRuns: 300 });
  });
});
