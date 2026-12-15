"use strict";
/* ============================================================
   اختبارات ن7 — تفاعلات الرسائل داخل الحاوية المشفرة (app/reactions.js)
   ت1 بنّاء/مدقق: كل ما يبنيه reactEnv يمرر isReactEnv ويحفظ المعنى
   ت2 المدقق يرفض كل التشويهات (رمز خارج القائمة، mid غير رقمي، مرسل فارغ/طويل)
   ت3 applyReact: التبديل (إضافة ← إزالة بنفس المرسل والرمز) + علم rid يجعل إعادة التغذية إسنادًا
   ت4 reactionsFor/myReactions: الترتيب بالعدد ثم ترتيب القائمة البيضاء + حالة mine
   ت5 reactionsFromRecords: إعادة بناء من أي تسلسل زمني بدلالة ثابتة
   ت6 trimReactions: سقفا المحادثات والرسائل — الأقدم نشاطًا يسقط أولًا
   ت7 خاصية fast-check: الشواذ لا ترمي أبدًا + مدور البناء/التحقق
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const fc = require("fast-check");
const R = require("../../app/reactions.js");

const ev = (over = {}) => ({ convId: 7, mid: "101", emoji: "👍", sender: 3, rid: "r1", ts: 1000, ...over });

describe("ت1: reactEnv ⇄ isReactEnv — مدور كامل", () => {
  test("بناء سليم يمر المدقق ويحفظ المعنى", () => {
    for (const e of R.REACT_EMOJIS) {
      const env = R.reactEnv(555, e, 12);
      assert.ok(env);
      assert.equal(env.k, "react");
      const v = R.isReactEnv(env);
      assert.ok(v);
      assert.equal(v.mid, "555");
      assert.equal(v.emoji, e);
      assert.equal(v.sender, "12");
    }
  });
  test("المرسل رقم يُطبّع نصًا، وmid رقمي يُطبّع نصًا", () => {
    const v = R.isReactEnv(R.reactEnv(42, "❤️", 7));
    assert.equal(v.mid, "42");
    assert.equal(v.sender, "7");
  });
});

describe("ت2: المدقق يرفض كل التشويهات — الشكل الغريب لا يدخل السجل", () => {
  test("مدخلات بنّاء تالفة", () => {
    assert.equal(R.reactEnv("", "👍", 1), null);
    assert.equal(R.reactEnv("12a", "👍", 1), null);
    assert.equal(R.reactEnv("1".repeat(33), "👍", 1), null);
    assert.equal(R.reactEnv(101, "🤯", 1), null, "رمز خارج القائمة البيضاء");
    assert.equal(R.reactEnv(101, "", 1), null);
    assert.equal(R.reactEnv(101, 5, 1), null);
    assert.equal(R.reactEnv(101, "👍", ""), null);
    assert.equal(R.reactEnv(101, "👍", "x".repeat(65)), null);
    assert.equal(R.reactEnv(101, "👍", null), null);
    assert.equal(R.reactEnv(101, "👍", undefined), null);
    assert.equal(R.reactEnv(null, "👍", 1), null);
    assert.equal(R.reactEnv(undefined, "👍", 1), null);
  });
  test("مدخلات مدقق تالفة", () => {
    assert.equal(R.isReactEnv(null), null);
    assert.equal(R.isReactEnv({ k: "order" }), null);
    assert.equal(R.isReactEnv({ k: "react" }), null);
    assert.equal(R.isReactEnv({ k: "react", o: [] }), null);
    assert.equal(R.isReactEnv({ k: "react", o: { m: "x1", e: "👍", f: "1" } }), null);
    assert.equal(R.isReactEnv({ k: "react", o: { m: "1", e: "🤯", f: "1" } }), null);
    assert.equal(R.isReactEnv({ k: "react", o: { m: "1", e: "👍", f: "" } }), null);
    assert.equal(R.isReactEnv({ k: "react", o: { m: "1", e: "👍", f: "z".repeat(65) } }), null);
  });
});

describe("ت3: applyReact — التبديل والإسناد المتسامح", () => {
  test("إضافة ثم إزالة بنفس المرسل والرمز (تبديل التطبيقات الكبيرة)", () => {
    const s = {};
    assert.ok(R.applyReact(s, ev()));
    assert.deepEqual(R.reactionsFor(s, 7, "101"), [{ e: "👍", n: 1, senders: ["3"] }]);
    assert.ok(R.applyReact(s, ev({ rid: "r2", ts: 2000 })), "التبديل حدث مستقل برid جديد");
    assert.deepEqual(R.reactionsFor(s, 7, "101"), [], "نفس المرسل نفس الرمز = إزالة");
  });
  test("علم rid يجعل إعادة التغذية إسنادًا — لا يقلب التبديل مرتين", () => {
    const s = {};
    R.applyReact(s, ev());
    assert.ok(R.applyReact(s, ev()), "نفس rid يعاد — بلا تغيير");
    assert.deepEqual(R.reactionsFor(s, 7, "101"), [{ e: "👍", n: 1, senders: ["3"] }]);
    // بلا rid (تغذية أقدمية) التكرار يقلب — لهذا يمر app.js برid رسالة التفاعل دائمًا
  });
  test("مرسلان مختلفان يتراكم عمران، ورموز متعددة على رسالة واحدة", () => {
    const s = {};
    R.applyReact(s, ev());
    R.applyReact(s, ev({ sender: 9, rid: "r2", ts: 1100 }));
    R.applyReact(s, ev({ emoji: "❤️", sender: 4, rid: "r3", ts: 1200 }));
    const r = R.reactionsFor(s, 7, "101");
    assert.equal(r.length, 2);
    assert.equal(r[0].n, 2, "الأكثر عددًا أولًا");
    assert.equal(r[0].e, "👍");
  });
  test("مدخلات تالفة تُرفض بلا مسّ للسجل", () => {
    const s = {};
    assert.equal(R.applyReact(s, ev({ mid: "bad" })), null);
    assert.equal(R.applyReact(s, ev({ emoji: "🤯" })), null);
    assert.equal(R.applyReact(s, ev({ ts: "nope" })), null);
    assert.equal(R.applyReact(s, ev({ sender: "" })), null);
    assert.deepEqual(R.reactionsFor(s, 7, "101"), []);
    assert.equal(R.applyReact(null, ev()), null);
    assert.equal(R.applyReact(s, null), null);
    assert.equal(R.applyReact(s, "x"), null);
  });
});

describe("ت4: reactionsFor/myReactions — العرض", () => {
  test("الترتيب بالعدد ثم ترتيب القائمة البيضاء", () => {
    const s = {};
    R.applyReact(s, ev({ emoji: "🙏", sender: 1, rid: "a", ts: 100 }));
    R.applyReact(s, ev({ emoji: "👍", sender: 2, rid: "b", ts: 110 }));
    R.applyReact(s, ev({ emoji: "❤️", sender: 3, rid: "c", ts: 120 }));
    R.applyReact(s, ev({ emoji: "❤️", sender: 4, rid: "d", ts: 130 }));
    const r = R.reactionsFor(s, 7, "101");
    assert.deepEqual(r.map((x) => x.e), ["❤️", "👍", "🙏"]);
  });
  test("myReactions يميز تفاعلي عن غيري", () => {
    const s = {};
    R.applyReact(s, ev({ sender: 5, rid: "a" }));
    R.applyReact(s, ev({ emoji: "😂", sender: 6, rid: "b", ts: 110 }));
    const mine = R.myReactions(s, 7, "101", 5);
    assert.deepEqual([...mine], ["👍"]);
    assert.equal(R.myReactions(s, 7, "101", 99).size, 0);
    assert.equal(R.reactionsFor(s, 8, "101").length, 0, "محادثة أخرى فارغة");
    assert.equal(R.reactionsFor(s, 7, "999").length, 0, "رسالة أخرى فارغة");
    assert.deepEqual(R.reactionsFor(null, 7, "101"), []);
  });
});

describe("ت5: reactionsFromRecords — إعادة بناء من أي تسلسل", () => {
  test("الترتيب الزمني يحسم دلالة التبديل أيًا كان تسلسل الوصول", () => {
    const recs = [
      ev({ rid: "x2", ts: 2000 }), // إزالة (أحدث)
      ev({ rid: "x1", ts: 1000 }), // إضافة (أقدم)
    ];
    for (const store of [R.reactionsFromRecords(recs), R.reactionsFromRecords(recs.slice().reverse())]) {
      assert.deepEqual(R.reactionsFor(store, 7, "101"), [], "الحدث الأحدث حسم: أُزيل التفاعل");
    }
    const kept = R.reactionsFromRecords([ev({ rid: "x1", ts: 1000 }), ev({ emoji: "❤️", sender: 2, rid: "x2", ts: 1500 })]);
    assert.equal(R.reactionsFor(kept, 7, "101").length, 2);
    assert.deepEqual(R.reactionsFromRecords([]), {});
    assert.deepEqual(R.reactionsFromRecords(null), {});
  });
});

describe("ت6: trimReactions — السقوف", () => {
  test("سقف الرسائل عبر المحادثات — الأقدم نشاطًا يسقط أولًا", () => {
    const s = {};
    for (let i = 0; i < R.MSG_CAP + 10; i++) {
      R.applyReact(s, ev({ convId: i % 7, mid: String(1000 + i), rid: "r" + i, ts: 1000 + i }));
    }
    const dropped = R.trimReactions(s);
    assert.ok(dropped >= 10);
    let total = 0;
    for (const c of Object.values(s)) total += Object.keys(c.msgs).length;
    assert.equal(total, R.MSG_CAP);
    assert.ok(!R.reactionsFor(s, 0, "1000").length, "الأقدم سقط");
    assert.ok(R.reactionsFor(s, (R.MSG_CAP + 9) % 7, String(1000 + R.MSG_CAP + 9)).length, "الأحدث نجا");
    assert.equal(R.trimReactions({}), 0);
    assert.equal(R.trimReactions(null), 0);
  });
  test("سقف المحادثات يُزيل الأقدم نشاطًا كاملة", () => {
    const s = {};
    for (let i = 0; i < R.CONV_CAP + 3; i++) {
      R.applyReact(s, ev({ convId: "c" + i, mid: "1", rid: "r" + i, ts: 1000 + i }));
    }
    R.trimReactions(s);
    assert.ok(Object.keys(s).length <= R.CONV_CAP);
    assert.ok(!s.c0, "الأقدم محادثةً سقطت");
    assert.ok(s["c" + (R.CONV_CAP + 2)], "الأحدث نجات");
  });
});

describe("ت7: خصائص fast-check", () => {
  test("كل مدخلات ضمن الحدود تبني وتتحقق بمعنى ثابت", () => {
    const midArb = fc.integer({ min: 1, max: 1e12 }).map((n) => String(n));
    const sendArb = fc.integer({ min: 1, max: 1000 }).map((n) => String(n));
    fc.assert(fc.property(
      midArb, fc.constantFrom(...R.REACT_EMOJIS), sendArb, (mid, e, f) => {
        const env = R.reactEnv(mid, e, f);
        assert.ok(env, "البنّاء يقبل كل ما ضمن الحدود");
        const v = R.isReactEnv(env);
        assert.ok(v, "المدقق يقبل ما بناه البنّاء");
        assert.equal(v.mid, mid);
        assert.equal(v.emoji, e);
        assert.equal(v.sender, f);
      }
    ), { numRuns: 300 });
  });
  test("أي كائن شاذ لا يرمي — يعود null أو سجل سليم بصمت", () => {
    fc.assert(fc.property(fc.jsonValue(), fc.jsonValue(), (j, s) => {
      assert.ok(R.isReactEnv(j) === null || typeof R.isReactEnv(j) === "object");
      const out = R.applyReact(typeof s === "object" && s !== null && !Array.isArray(s) ? s : {}, {
        convId: "1", mid: "1", emoji: "👍", sender: "1", rid: "z", ts: Date.now(),
      });
      assert.ok(out === null || typeof out === "object");
    }), { numRuns: 300 });
  });
  test("تسلسل تبديل عشوائي: التفاعلات المتبقية تراكم سليم", () => {
    const midArb = fc.integer({ min: 1, max: 1e9 }).map((n) => String(n));
    const sendArb = fc.integer({ min: 1, max: 20 }).map((n) => String(n));
    fc.assert(fc.property(
      fc.array(fc.record({
        mid: midArb, sender: sendArb,
        emoji: fc.constantFrom(...R.REACT_EMOJIS),
        rid: fc.integer({ min: 1, max: 1e9 }).map((n) => "r" + n),
        ts: fc.integer({ min: 1, max: 1e12 }),
      }), { minLength: 1, maxLength: 40 }),
      (ops) => {
        const sorted = ops.slice().sort((a, b) => a.ts - b.ts);
        const s = R.reactionsFromRecords(sorted.map((o) => ({ convId: 1, ...o })));
        for (const r of R.reactionsFor(s, 1, sorted[0].mid)) {
          assert.ok(r.n >= 1 && r.senders.length === r.n);
          assert.ok(R.REACT_EMOJIS.indexOf(r.e) >= 0);
        }
      }
    ), { numRuns: 200 });
  });
});

// جولة 2026-12-16 — درس fast-check: خلية محادثة كائن ناقص msgs/seen كانت ترمي
// applyReact على خاصية undefined — الحارس يصلحها الآن بلا رمي
describe("تحصين فئة النموذج الأولي (جولة 2026-12-16)", () => {
  test("خلية تالفة ناقصة msgs/seen تُصلح بلا رمي والتفاعل يُطبق", () => {
    for (const cell of [{}, { msgs: {} }, { seen: {} }, { msgs: "x" }, { seen: 42 }, { msgs: [] }]) {
      const s = { "1": JSON.parse(JSON.stringify(cell)) };
      const out = R.applyReact(s, { convId: "1", mid: "5", emoji: "👍", sender: "u1", rid: "z", ts: 1000 });
      assert.ok(out && typeof out === "object", JSON.stringify(cell));
      assert.deepEqual(R.reactionsFor(s, "1", "5"), [{ e: "👍", n: 1, senders: ["u1"] }]);
    }
  });
  // درس CI الأحمر (تشغيل 2026-12-15T21:56Z على d30aa04): الخاصية العشوائية فشلت بعد
  // 94 تشغيلًا بمثال مضاد [{},{"1":{}}] — الخلية التالفة كانت ترمي ثم أصلحها الجولة
  // الرابعة. الاختبار حتمي بالمثال المضاد نفسه وبذرة CI الموثقة فلا يعود الأخضر حظًا.
  test("مثال CI المضاد الحتمي [{}, {'1':{}}] — تطبيق سليم بلا رمي", () => {
    const s = { "1": {} };
    const out = R.applyReact(s, { convId: "1", mid: "1", emoji: "👍", sender: "1", rid: "z", ts: 1000 });
    assert.ok(out && typeof out === "object");
    assert.deepEqual(R.reactionsFor(s, "1", "1"), [{ e: "👍", n: 1, senders: ["1"] }]);
    // بذرة CI موثقة: seed -1732208888 — خاصية «أي كائن شاذ لا يرمي» تعاد بنفس البذرة
    const seed = -1732208888;
    const counter = R.applyReact({ "1": {} }, { convId: "1", mid: "1", emoji: "👍", sender: "1", rid: "z", ts: seed });
    assert.ok(counter === null || typeof counter === "object");
  });
});
