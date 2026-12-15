"use strict";
/* ============================================================
   اختبارات N2/N3/N4 — وضع التاجر
   وحدة نقية app/merchant.js — بلا شبكة ولا خادم ولا DOM
   سلسلة الحالات + مخفّض السجل + الإحصاءات + المتأخرات + السقوف
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const M = require("../../app/merchant.js");

// أساس زمني ثابت عند ظهر اليوم المحلي — يضمن حدود «اليوم» بلا لغز المناطق الزمنية
const NOW = (() => { const d = new Date(); d.setHours(12, 0, 0, 0); return d.getTime(); })();
const H = 3600 * 1000;

describe("N2: سلسلة حالات الطلب", () => {
  test("سلسلة أحادية الاتجاه: استُلم ← يُجهَّز ← في الطريق ← تم التسليم ← لا شيء", () => {
    assert.deepEqual(M.ORDER_STATES, ["received", "preparing", "onway", "delivered"]);
    assert.equal(M.nextState("received"), "preparing");
    assert.equal(M.nextState("preparing"), "onway");
    assert.equal(M.nextState("onway"), "delivered");
    assert.equal(M.nextState("delivered"), null); // حالة نهائية
    assert.equal(M.nextState("hacked"), null);   // حالة غير معروفة
  });
  test("isValidState/stateIndex: صالح فقط أعضاء السلسلة", () => {
    for (const s of M.ORDER_STATES) assert.equal(M.isValidState(s), true);
    assert.equal(M.isValidState(""), false);
    assert.equal(M.isValidState("delivered "), false);
    assert.equal(M.isValidState(null), false);
    assert.equal(M.stateIndex("onway"), 2);
    assert.equal(M.stateIndex("x"), -1);
  });
  test("orderEnv: بنّاء سليم — sid وحالة وملاحظة تُقص إلى السقف", () => {
    const env = M.orderEnv("oabc123", "received", "  بوفية دجاج مع بطاطا  ");
    assert.equal(env.k, "order");
    assert.equal(env.o.sid, "oabc123");
    assert.equal(env.o.s, "received");
    assert.equal(env.o.n, "بوفية دجاج مع بطاطا");
    const longNote = "x".repeat(500);
    assert.equal(M.orderEnv("s", "received", longNote).o.n.length, M.NOTE_MAX);
    // ملاحظة فارغة/مسافات فقط تُسقط
    assert.equal(M.orderEnv("s", "received", "   ").o.n, undefined);
  });
  test("orderEnv: يرفض sid الفارغ/الطويل والحالة غير المعروفة", () => {
    assert.equal(M.orderEnv(null, "received"), null);
    assert.equal(M.orderEnv("", "received"), null);
    assert.equal(M.orderEnv("x".repeat(65), "received"), null);
    assert.equal(M.orderEnv("sid", "flying"), null);
    assert.equal(M.orderEnv("sid", undefined), null);
    assert.equal(M.orderEnv("sid", "received").o.s, "received");
  });
  test("isOrderEnv: مدقق صارم — أي شكل غريب يعود null", () => {
    assert.equal(M.isOrderEnv(null), null);
    assert.equal(M.isOrderEnv({ k: "text", x: "hi" }), null);   // نص عادي ليس طلبًا
    assert.equal(M.isOrderEnv({ k: "order" }), null);            // بلا o
    assert.equal(M.isOrderEnv({ k: "order", o: "str" }), null);  // o ليس كائنًا
    assert.equal(M.isOrderEnv({ k: "order", o: [] }), null);     // o مصفوفة
    assert.equal(M.isOrderEnv({ k: "order", o: { sid: "", s: "received" } }), null);
    assert.equal(M.isOrderEnv({ k: "order", o: { sid: "a", s: "bogus" } }), null);
    const ok = M.isOrderEnv({ k: "order", o: { sid: "sid9", s: "onway", n: "طويل".repeat(200) } });
    assert.equal(ok.state, "onway");
    assert.ok(ok.note.length <= M.NOTE_MAX);
    assert.deepEqual(M.isOrderEnv({ k: "order", o: { sid: "sid9", s: "received" } }), { sid: "sid9", state: "received" });
  });
});

describe("N3/N4: مخفّض السجل المحلي", () => {
  test("إنشاء الطلب من العميل: createdAt+selfCreated=false، ومن التاجر: selfCreated=true", () => {
    const l1 = M.ordersFromRecords([{ sid: "a1", state: "received", ts: NOW - H, mine: false, convId: 7 }]);
    assert.equal(l1.a1.createdAt, NOW - H);
    assert.equal(l1.a1.selfCreated, false);
    assert.equal(l1.a1.firstTouchTs, null);
    const l2 = M.ordersFromRecords([{ sid: "a2", state: "received", ts: NOW - H, mine: true, convId: 7 }]);
    assert.equal(l2.a2.selfCreated, true);
    assert.equal(l2.a2.firstTouchTs, null); // طلب صادر: لا يُقاس عليه زمن رد
  });
  test("التقدم أحادي الاتجاه: لا تراجع ولا شرطة مكررة، والتسليم نهائي", () => {
    const l = M.ordersFromRecords([
      { sid: "b1", state: "received", ts: NOW - 3 * H, mine: false, convId: 1 },
      { sid: "b1", state: "onway", ts: NOW - H, mine: true, convId: 1 },
      { sid: "b1", state: "preparing", ts: NOW - 2 * H, mine: true, convId: 1 }, // تراجع — يُرفض
      { sid: "b1", state: "onway", ts: NOW - 0.5 * H, mine: true, convId: 1 },   // تكرار نفس الحالة
      { sid: "b1", state: "delivered", ts: NOW - 0.25 * H, mine: true, convId: 1 },
    ]);
    assert.equal(l.b1.state, "delivered");
    assert.equal(l.b1.stateTs, NOW - 0.25 * H);
  });
  test("أول رد فعلي: أول حدث من جهازي بعد طلب العميل يضبط firstTouchTs", () => {
    const l = M.ordersFromRecords([
      { sid: "c1", state: "received", ts: NOW - 2 * H, mine: false, convId: 3 },
      { sid: "c1", state: "preparing", ts: NOW - H, mine: true, convId: 3 },
    ]);
    assert.equal(l.c1.firstTouchTs, NOW - H);
  });
  test("إعادة التغذية (إعادة رندر/صدى) إسناد متسامح لا يفسد شيئًا", () => {
    const l = {};
    const ev = { sid: "d1", state: "received", ts: NOW - H, mine: false, convId: 9 };
    M.applyEvent(l, ev);
    M.applyEvent(l, ev);
    M.applyEvent(l, ev);
    assert.equal(Object.keys(l).length, 1);
    assert.equal(l.d1.createdAt, NOW - H);
    assert.equal(l.d1.history.length, 3); // السجل الخام يحتفظ، لكن المنطق الأحادي ثابت
  });
  test("رفض الأحداث الفاسدة: sid غير صالح أو ts غير رقمي", () => {
    const l = {};
    assert.equal(M.applyEvent(l, { sid: "", state: "received", ts: NOW }), null);
    assert.equal(M.applyEvent(l, { sid: "x", state: "bogus", ts: NOW }), null);
    assert.equal(M.applyEvent(l, { sid: "x", state: "received", ts: "soon" }), null);
    assert.equal(M.applyEvent(l, null), null);
    assert.deepEqual(l, {});
  });
  test("ordersFromRecords: سجل أحداث غير مرتب — الإنشاء هو الأقدم لا الأول", () => {
    const l = M.ordersFromRecords([
      { sid: "e1", state: "preparing", ts: NOW - H, mine: true, convId: 2 },
      { sid: "e1", state: "received", ts: NOW - 2 * H, mine: false, convId: 2 },
    ]);
    assert.equal(l.e1.createdAt, NOW - 2 * H);
    assert.equal(l.e1.selfCreated, false);
    assert.equal(l.e1.state, "preparing");
    assert.equal(l.e1.firstTouchTs, NOW - H);
  });
});

describe("N3: إحصاءات لوحة التاجر", () => {
  function sampleLedger() {
    return M.ordersFromRecords([
      // اليوم: طلب عميل بلا رد — غير مُجاب
      { sid: "u1", state: "received", ts: NOW - 0.5 * H, mine: false, convId: 10 },
      // اليوم: طلب عميل رُد عليه بعد 20 دقيقة
      { sid: "u2", state: "received", ts: NOW - 2 * H, mine: false, convId: 10 },
      { sid: "u2", state: "preparing", ts: NOW - 2 * H + 20 * 60 * 1000, mine: true, convId: 10 },
      // اليوم: طلب صادر من التاجر نفسه — لا يُحتسب غير مُجاب ولا في متوسط الرد
      { sid: "u3", state: "received", ts: NOW - 1 * H, mine: true, convId: 11 },
      // اليوم: طلب اكتمل التسليم
      { sid: "u4", state: "received", ts: NOW - 5 * H, mine: false, convId: 10 },
      { sid: "u4", state: "delivered", ts: NOW - 3 * H, mine: true, convId: 10 },
      // أمس: لا يدخل عداد اليوم
      { sid: "u5", state: "received", ts: NOW - 25 * H, mine: false, convId: 10 },
    ]);
  }
  test("طلبات اليوم: أربعة (u1..u4) — أمس مستبعد", () => {
    const s = M.merchantStats(sampleLedger(), { now: NOW });
    assert.equal(s.ordersToday, 4);
  });
  test("غير المُجابة: بقي على استُلم بلا أول رد — والأقدم أولًا؛ أمس يظل غير مُجاب (بلا فلتر يوم)", () => {
    const s = M.merchantStats(sampleLedger(), { now: NOW });
    assert.equal(s.unansweredCount, 2); // u1 (اليوم) + u5 (أمس) — عدم الرد لا ينتهي بانتهاء اليوم
    assert.deepEqual(s.unanswered.map((u) => u.sid), ["u5", "u1"]);
    assert.equal(s.unanswered[1].convId, 10);
  });
  test("متوسط أول رد: من (u2)+(u4) — (20د + 120د)/2؛ والصادر لا يفسد المتوسط", () => {
    const s = M.merchantStats(sampleLedger(), { now: NOW });
    assert.equal(s.repliesMeasured, 2); // u2 رُد عند التجهيز، u4 رُد عند التسليم
    assert.equal(s.avgFirstReplyMs, 70 * 60 * 1000); // (20 + 120) / 2
  });
  test("سُلّمت اليوم: واحد (u4)", () => {
    const s = M.merchantStats(sampleLedger(), { now: NOW });
    assert.equal(s.deliveredToday, 1);
  });
  test("سجل فارغ/غير صالح: أصفار وبلا انفجار", () => {
    for (const empty of [{}, null, undefined, "junk"]) {
      const s = M.merchantStats(empty, { now: NOW });
      assert.equal(s.ordersToday, 0);
      assert.equal(s.unansweredCount, 0);
      assert.equal(s.avgFirstReplyMs, null);
      assert.equal(s.deliveredToday, 0);
    }
  });
});

describe("N4: المتأخرات (زمن الرد المقرر)", () => {
  test("المتأخر = غير مُجاب تجاوز SLA — الحد نفسه محسوب، وأقل منه مستبعد", () => {
    const l = M.ordersFromRecords([
      { sid: "f1", state: "received", ts: NOW - 61 * 60 * 1000, mine: false, convId: 1 },
      { sid: "f2", state: "received", ts: NOW - 59 * 60 * 1000, mine: false, convId: 1 },
      { sid: "f3", state: "received", ts: NOW - 60 * 60 * 1000, mine: false, convId: 2 }, // على الحد — محسوب
    ]);
    const due = M.dueFollowups(l, { now: NOW, slaMs: M.ORDER_DEFAULT_SLA_MS });
    assert.deepEqual(due.map((d) => d.sid).sort(), ["f1", "f3"]);
    assert.ok(due[0].waitingMs > 0);
  });
  test("درس «وين الطلب ياعم»: SLA الافتراضي ساعة واحدة", () => {
    assert.equal(M.ORDER_DEFAULT_SLA_MS, 60 * 60 * 1000);
    const l = M.ordersFromRecords([{ sid: "g1", state: "received", ts: NOW - 30 * 60 * 1000, mine: false, convId: 1 }]);
    assert.equal(M.dueFollowups(l, { now: NOW }).length, 0); // نصف ساعة: ما زال ضمن الوقت
  });
});

describe("السقوف: لا نمو بلا حدود", () => {
  test("trimLedger: فوق السقف يسقط الأقدم إنشاءً، ويعيد عدد المساقط", () => {
    const l = {};
    for (let i = 0; i < M.LEDGER_CAP + 7; i++) {
      M.applyEvent(l, { sid: "s" + i, state: "received", ts: NOW + i * 1000, mine: false, convId: 1 });
    }
    assert.equal(Object.keys(l).length, M.LEDGER_CAP + 7);
    const dropped = M.trimLedger(l);
    assert.equal(dropped, 7);
    assert.equal(Object.keys(l).length, M.LEDGER_CAP);
    assert.equal(l["s" + (M.LEDGER_CAP + 6)].createdAt != null, true);  // الأحدث بقى
    assert.equal(l["s0"], undefined);                                    // الأقدم سقط
    assert.equal(M.trimLedger({ a: { createdAt: NOW } }), 0);            // تحت السقف
    assert.equal(M.trimLedger(null), 0);
  });
  test("سقف سجل التحولات لكل طلب ثابت (HISTORY_CAP)", () => {
    const l = {};
    for (let i = 0; i < 30; i++) {
      M.applyEvent(l, { sid: "h1", state: i === 0 ? "received" : "preparing", ts: NOW + i * 1000, mine: i > 0, convId: 1 });
    }
    assert.equal(l.h1.history.length, M.HISTORY_CAP);
  });
});

// جولة 2026-12-16 — درس fast-check (فئة النموذج الأولي): العقد الأصلي (خص1) يبقى
// كل نص ≤64 مقبولًا، والفساد عولج في طبقة السجل: القراءة بـhasOwn والكتابة بـdefineProperty
// فكل معرف نصي يصير مدخلًا ملكيًا بلا تلويث النموذج الأولي مهما كان
describe("تحصين فئة النموذج الأولي (جولة 2026-12-16)", () => {
  test("العقد الأصلي: كل نص ≤64 يمر البنّاء والمدقق — بلا تضييق حروف", () => {
    for (const sid of ["valueOf", "__proto__", "constructor", "a b", "a\nb", "ا", "x".repeat(64)]) {
      const env = M.orderEnv(sid, "received");
      assert.ok(env, String(sid));
      const v = M.isOrderEnv(env);
      assert.ok(v && v.sid === sid, String(sid));
    }
    // خارج العقد حصرًا: أطول من الحد والقيم غير النصية
    assert.equal(M.orderEnv("x".repeat(65), "received"), null);
    assert.equal(M.isOrderEnv({ k: "order", o: { sid: "x".repeat(65), s: "received" } }), null);
  });
  test("applyEvent على أي معرف نصي يصنع مدخلاً ملكياً بلا تلويث النموذج الأولي", () => {
    for (const sid of ["valueOf", "__proto__", "constructor", "hasOwnProperty", "S1"]) {
      const l = {};
      const e = M.applyEvent(l, { sid, state: "received", ts: NOW, mine: false, convId: 1 });
      assert.ok(e && e.createdAt === NOW, sid + ": الحدث يُسند إلى مدخل جديد");
      assert.ok(Object.prototype.hasOwnProperty.call(l, sid), sid + ": المدخل ملكي");
      assert.equal(Object.keys(l).length, 1, sid + ": مفتاح واحد قابل للعدّ");
      assert.equal(Object.getPrototypeOf(l), Object.prototype, sid + ": النموذج الأولي نظيف");
      assert.equal(M.merchantStats(l, { now: NOW }).ordersToday, 1, sid + ": العدادات تراه");
    }
  });
  test("المدخل الملكي فوق __proto__ يتحرك ويتقدم كأي طلب", () => {
    const l = {};
    M.applyEvent(l, { sid: "__proto__", state: "received", ts: NOW, mine: false, convId: 1 });
    M.applyEvent(l, { sid: "__proto__", state: "preparing", ts: NOW + 1000, mine: false, convId: 1 });
    const e = l["__proto__"];
    assert.ok(e && e.state === "preparing" && e.createdAt === NOW);
    assert.equal(e.history.length, 2);
  });
});
