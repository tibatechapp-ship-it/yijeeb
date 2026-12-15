"use strict";
/* ============================================================
   اختبارات خاصية (property-based) بـ fast-check — الزبدة المنهجية
   من أدوات الاختبار المفتوحة المصدر: خصائص ثابتة تُفحَص على مئات
   المدخلات العشوائية بدل حالات يدوية تلتقط ما صمّمها صاحبها فقط.
   خص1 بنّاء/مدقق حمولة الطلب: كل خرج orderEnv يمر isOrderEnv ويحفظ المعنى
   خص2 التقدم أحادي الاتجاه: مهما تتابعت الأحداث لا ترجع الحالة أبدًا
   خص3 سقف السجل: trimLedger لا يتجاوز LEDGER_CAP والأحدث إنشاءً ينجو
   خص4 التذكير: المتأخرات جزء أصيل من غير المُجابة وانتظارها ≥ SLA
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const fc = require("fast-check");
const M = require("../../app/merchant.js");

describe("خص1: orderEnv ⇄ isOrderEnv — مدور كامل تحت مئات المدخلات", () => {
  const sidArb = fc.string({ minLength: 1, maxLength: 64 }).filter((s) => !s.includes("\u0000"));
  const noteArb = fc.option(fc.string({ maxLength: 300 }), { nil: undefined });
  const stateArb = fc.constantFrom(...M.ORDER_STATES);

  test("كل خرج صالح يمر المدقق ويحفظ الهوية والحالة والملاحظة المقصوصة", () => {
    fc.assert(fc.property(sidArb, stateArb, noteArb, (sid, s, note) => {
      const env = M.orderEnv(sid, s, note);
      assert.ok(env, "البنّاء يقبل كل ما ضمن الحدود");
      const v = M.isOrderEnv(env);
      assert.ok(v, "المدقق يقبل ما بناه البنّاء");
      assert.equal(v.sid, sid);
      assert.equal(v.state, s);
      if (note && note.trim()) assert.equal(v.note, note.trim().slice(0, M.NOTE_MAX));
      else assert.equal(v.note, undefined);
    }), { numRuns: 300 });
  });

  test("كل تشويه بعد البناء يُرفض — الشكل الغريب لا يدخل السجل أبدًا", () => {
    fc.assert(fc.property(sidArb, stateArb, fc.oneof(fc.constant(null), fc.string({ maxLength: 20 })), (sid, s, garbage) => {
      const env = M.orderEnv(sid, s);
      const v = M.isOrderEnv(env);
      assert.ok(v);
      assert.equal(M.isOrderEnv({ ...env, o: { ...env.o, sid: "" } }), null);
      assert.equal(M.isOrderEnv({ ...env, o: { ...env.o, s: "refunded" } }), null);
      assert.equal(M.isOrderEnv({ ...env, o: garbage }), null);
      assert.equal(M.isOrderEnv({ k: "order" }), null);
      assert.equal(M.isOrderEnv(null), null);
      assert.equal(M.isOrderEnv({ k: "other", o: {} }), null);
    }), { numRuns: 200 });
  });
});

describe("خص2: التقدم أحادي الاتجاه تحت أي تسلسل أحداث", () => {
  test("الحالة النهائية = أعلى مؤشر ورد، مهما كان ترتيب الأزمنة والأنواع", () => {
    fc.assert(fc.property(
      fc.array(fc.tuple(fc.constantFrom(...M.ORDER_STATES), fc.nat(10_000_000)), { minLength: 1, maxLength: 40 }),
      fc.boolean(),
      (seq, mine) => {
        const ledger = {};
        const events = seq.map(([s, dt], i) => ({ sid: "S", state: s, ts: 1000 + i * 100 + dt, mine }));
        for (const ev of events) M.applyEvent(ledger, ev);
        const e = ledger["S"];
        assert.ok(e, "الطلب يُنشأ دائمًا");
        const maxIdx = Math.max(...seq.map(([s]) => M.stateIndex(s)));
        assert.equal(M.stateIndex(e.state), maxIdx, "لا تراجع تحت أي تسلسل");
        assert.ok(e.history.length <= M.HISTORY_CAP, "سجل التحولات لا يتجاوز سقفه");
        // الإنشاء يُسجل عند أول «استُلم» حصرًا — تسلسل بلا استُلم يبقي createdAt فارغًا (سلوك مقصود)
        const hasReceived = seq.some(([s]) => s === "received");
        assert.equal(e.createdAt != null, hasReceived, "الإنشاء إذا وفقط عند ورود استُلم");
      }
    ), { numRuns: 200 });
  });
});

describe("خص3: سقف السجل LEDGER_CAP", () => {
  test("trimLedger يُبقي الأحدث إنشاءً ويسقط الأقدم ولا يتجاوز السقف أبدًا", () => {
    fc.assert(fc.property(fc.nat(M.LEDGER_CAP + 30), fc.nat(5_000_000), (n, base) => {
      const ledger = {};
      for (let i = 0; i < n; i++) {
        M.applyEvent(ledger, { sid: "s" + i, state: "received", ts: base + i, mine: true });
      }
      M.trimLedger(ledger);
      assert.ok(Object.keys(ledger).length <= M.LEDGER_CAP, "السقف صارم");
      if (n > M.LEDGER_CAP) {
        assert.ok(ledger["s" + (n - 1)], "الأحدث إنشاءً ينجو دائمًا");
        assert.ok(!ledger["s0"], "الأقدم إنشاءً يسقط أولًا");
      } else {
        assert.equal(Object.keys(ledger).length, n, "دون السقف لا يُسقط شيء");
      }
    }), { numRuns: 60 });
  });
});

describe("خص4: تذكير غير المُجاب — المتأخرات جزء أصيل من غير المُجابة", () => {
  test("لكل زمنٍ وسجل: كل متأخر غير مُجاب، وانتظاره ≥ SLA، وغير المتأخر كله في القائمة", () => {
    fc.assert(fc.property(
      fc.nat(60), fc.nat(8 * 60 * 60 * 1000), fc.nat(3 * 60 * 60 * 1000),
      (count, baseAge, extra) => {
        const ledger = {};
        const now = 1_000_000_000_000;
        for (let i = 0; i < count; i++) {
          // طلبات واردة من عملاء بلا أي رد من جهاز التاجر
          M.applyEvent(ledger, { sid: "o" + i, state: "received", ts: now - baseAge - i, mine: false });
        }
        const sla = 60 * 60 * 1000 + extra;
        const stats = M.merchantStats(ledger, { now });
        const due = M.dueFollowups(ledger, { now, slaMs: sla });
        const unansIds = new Set(stats.unanswered.map((u) => u.sid));
        for (const d of due) {
          assert.ok(unansIds.has(d.sid), "كل متأخر غير مُجاب");
          assert.ok(d.waitingMs >= sla, "انتظار المتأخر ≥ SLA");
        }
        const dueIds = new Set(due.map((u) => u.sid));
        for (const u of stats.unanswered) {
          if (u.waitingMs >= sla) assert.ok(dueIds.has(u.sid), "كل تجاوز SLA يظهر في المتأخرات");
        }
        assert.equal(stats.unansweredCount, stats.unanswered.length);
      }
    ), { numRuns: 150 });
  });
});
