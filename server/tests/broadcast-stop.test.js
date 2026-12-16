"use strict";
/* ============================================================
   اختبارات M1.4 — خيار الإيقاف داخل رسالة البث نفسها وسجل إيقاف موحد
   ت1 مظروف البث: {k:"bcast", x} يُبنى عبر composeText ويُدقق صرمة
   ت2 طلب الإيقاف: {k:"bstop", v:1} حمولة ثابتة ومدقق صارم
   ت3 التحكم الإيجابي (معيار القبول): عميل أوقف نفسه من داخل رسالة البث
      يُستثنى من البث التالي فورًا ويُمنع إعادة إدراجه — اختبار واحد كامل
   ت4 سجل الإيقاف الموحد: أحدث طلب يفوز، والمصدران (يدوي/مستلم) يقرآن
      السجل نفسه، والشواذ لا ترمي ولا تفسد السجل
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const B = require("../../app/broadcast.js");

const dmConv = (id, over = {}) => ({ id, type: "dm", peerPublicKey: "PK" + id, ...over });

describe("ت1: مظروف البث {k:\"bcast\", x}", () => {
  test("يُبنى من نص مركب — قصّ وتنظيف واحد عبر composeText", () => {
    const env = B.bcastEnv("  عرض اليوم: خصم 20٪  ");
    assert.ok(env);
    assert.equal(env.k, "bcast");
    assert.equal(env.x, "عرض اليوم: خصم 20٪");
  });
  test("النص الفاسد يرفض — فارغ/شاذ؛ والطويل يُقصّ للسقف (سلوك composeText الموثق)", () => {
    for (const bad of ["", "   ", null, undefined, 42, {}]) {
      assert.equal(B.bcastEnv(bad), null, String(typeof bad) + ":" + String(bad).slice(0, 6));
    }
    const long = B.bcastEnv("x".repeat(B.MSG_MAX + 1));
    assert.ok(long);
    assert.equal(long.x.length, B.MSG_MAX); // قصّ واحد قبل التغليف — لا رفض
  });
  test("المُدقق الصارم يقبل المظروف السليم ويرفض الشواذ بلا رمي", () => {
    assert.equal(B.isBcastEnv(B.bcastEnv("نص سليم")), true);
    assert.equal(B.isBcastEnv(null), false);
    assert.equal(B.isBcastEnv(undefined), false);
    assert.equal(B.isBcastEnv("bcast"), false);
    assert.equal(B.isBcastEnv([]), false);
    assert.equal(B.isBcastEnv({ k: "bcast" }), false); // بلا نص
    assert.equal(B.isBcastEnv({ k: "bcast", x: 42 }), false);
    assert.equal(B.isBcastEnv({ k: "bcast", x: "   " }), false);
    assert.equal(B.isBcastEnv({ k: "bcast", x: "x".repeat(B.MSG_MAX + 1) }), false);
    assert.equal(B.isBcastEnv({ k: "text", x: "نص عادي" }), false); // نوع آخر لا يُعرض كبث
  });
});

describe("ت2: طلب الإيقاف {k:\"bstop\", v:1}", () => {
  test("حمولة ثابتة بإصدار موثق", () => {
    assert.deepEqual(B.stopEnv(), { k: "bstop", v: 1 });
    assert.equal(B.STOP_KIND, "bstop");
    assert.equal(B.STOP_VER, 1);
  });
  test("المُدقق الصارم يرفض كل ما عدا الحمولة الدقيقة", () => {
    assert.equal(B.isStopEnv(B.stopEnv()), true);
    assert.equal(B.isStopEnv(null), false);
    assert.equal(B.isStopEnv({ k: "bstop" }), false); // بلا إصدار
    assert.equal(B.isStopEnv({ k: "bstop", v: 2 }), false); // إصدار غريب
    assert.equal(B.isStopEnv({ k: "bstop", v: "1" }), false); // نص لا رقم
    assert.equal(B.isStopEnv({ k: "react", v: 1 }), false);
    // شواذ لا ترمي (درس fast-check: كل مدقق يجب أن ينجو من الكائنات الغريبة)
    for (const weird of [42, "bstop", [], { toString: null }, { k: { toString: null }, v: 1 }]) {
      assert.equal(B.isStopEnv(weird), false);
    }
  });
});

describe("ت3: التحكم الإيجابي — معيار قبول M1.4 حرفيًا", () => {
  test("عميل أوقف نفسه من داخل رسالة البث يُستثنى من البث التالي فورًا ويُمنع إعادة إدراجه", () => {
    // لوحة التاجر: قائمة بعميلين في محادثتيهما الخاصة
    let { store, list } = B.createList(B.newStore(), "عملاء المتجر", 1000);
    store = B.addMember(store, list.id, 101, 1001).store;
    store = B.addMember(store, list.id, 102, 1002).store;
    const convs = [dmConv(101), dmConv(102)];
    // قبل الإيقاف: الاثنان مستهدفان
    const plan0 = B.planSend(store, list.id, convs, 2000);
    assert.equal(plan0.targets.length, 2);
    assert.equal(plan0.skippedOptOut, 0);
    // العميل 102 يضغط «إيقاف الإعلانات» داخل رسالة البث نفسها → يصل طلب {k:"bstop"}
    // → التاجر يطبّقه على سجل الإيقاف الموحد فور استلامه (بلا أي إجراء يدوي)
    const req = B.stopEnv();
    assert.equal(B.isStopEnv(req), true);
    const applied = B.applyStopRequest(store, 102, 3000);
    assert.equal(applied.changed, true);
    assert.equal(applied.inLists, 1); // ما يزال عضوًا في القائمة — يظهر بعلامة 🚫 لا يُمحى صمتًا
    store = applied.store;
    // فورًا: البث التالي يستثنيه
    const plan1 = B.planSend(store, list.id, convs, 3001);
    assert.equal(plan1.targets.length, 1);
    assert.equal(plan1.targets[0].id, 101);
    assert.equal(plan1.skippedOptOut, 1);
    // وإعادة إدراجه ممنوعة حتى لو حاول التاجر يدويًا
    const readd = B.addMember(store, list.id, 102, 3002);
    assert.equal(readd.added, false);
    assert.equal(readd.reason, "optout");
    // وعلى العميل نفسه: isOptedOut صادق — لا مسار يفصل السجلين
    assert.equal(B.isOptedOut(store, 102), true);
    assert.equal(B.isOptedOut(store, 101), false);
  });
  test("التوقيت الفوري: ما بين التخطيط والبث لا نافذة تسرب — الإيقاف يُطبق قبل كل planSend", () => {
    let { store, list } = B.createList(B.newStore(), "ق", 1);
    store = B.addMember(store, list.id, 7, 2).store;
    // حلقة: خطة → إيقاف → خطة — لا خطة تمرر من أوقف نفسه بعد تطبيق السجل
    let plan = B.planSend(store, list.id, [dmConv(7)], 10);
    assert.equal(plan.targets.length, 1);
    store = B.applyStopRequest(store, 7, 11).store;
    plan = B.planSend(store, list.id, [dmConv(7)], 12);
    assert.equal(plan.targets.length, 0);
    assert.equal(plan.skippedOptOut, 1);
  });
});

describe("ت4: سجل الإيقاف الموحد — الدلالة والشواذ", () => {
  test("أحدث طلب يفوز، والتحديث المتكرر لا يُنشئ إدخالًا ثانيًا", () => {
    let { store } = B.applyStopRequest(B.newStore(), 5, 100);
    assert.equal(Object.keys(store.optOut).length, 1);
    assert.equal(store.optOut[5], 100);
    const again = B.applyStopRequest(store, 5, 250);
    assert.equal(again.changed, true); // الطابع تحدث
    assert.equal(again.store.optOut[5], 250);
    assert.equal(Object.keys(again.store.optOut).length, 1);
    // طقدم لا يرجع الساعة للخلف
    const older = B.applyStopRequest(again.store, 5, 50);
    assert.equal(older.changed, false);
    assert.equal(older.store.optOut[5], 250);
  });
  test("السجل الموحد يخدم المسارين: يدوي (optOutSet) ومستلم (applyStopRequest) بلا تعارض", () => {
    let { store } = B.optOutSet(B.newStore(), 9, 100); // مسار التاجر اليدوي القديم
    store = B.applyStopRequest(store, 8, 101).store;   // مسار المستلم الجديد
    assert.equal(B.isOptedOut(store, 9), true);
    assert.equal(B.isOptedOut(store, 8), true);
    const convs = [dmConv(8), dmConv(9)];
    let { store: st2, list } = B.createList(store, "ق", 1);
    // كلا المسارين يمنع الإضافة من السجل الموحد نفسه
    const a8 = B.addMember(st2, list.id, 8, 3);
    assert.equal(a8.added, false); assert.equal(a8.reason, "optout");
    const a9 = B.addMember(st2, list.id, 9, 3);
    assert.equal(a9.added, false); assert.equal(a9.reason, "optout");
    st2 = a9.store;
    // قائمة بلا أعضاء إذًا — ولا بث لأحد، ولا إدخال مخفي للإيقافين في القائمة
    const plan = B.planSend(st2, list.id, convs, 200);
    assert.equal(plan.targets.length, 0);
    assert.equal(plan.skippedOptOut, 0);
  });
  test("الشواذ لا ترمي ولا تفسد السجل", () => {
    for (const [cid, now] of [[null, 1], [undefined, 1], ["", 1], [42, NaN], [{ toString: null }, 1], [5, "not-a-time"], [5, {}]]) {
      const r = B.applyStopRequest(B.newStore(), cid, now);
      assert.equal(r.changed, false, "case:" + typeof cid + "/" + typeof now); // رسالة بلا تحويل للشاذ (String({toString:null}) ترمي)
      assert.equal(Object.keys(r.store.optOut).length, 0);
    }
    // إيقاف لعميل ليس في أي قائمة: يُسجل ويمنع الإضافة لاحقًا (الاستباقية)
    const r = B.applyStopRequest(B.newStore(), 77, 500);
    assert.equal(r.changed, true);
    assert.equal(r.inLists, 0);
    const { store: st3, list: l3 } = B.createList(r.store, "ق جديدة", 550);
    const blocked = B.addMember(st3, l3.id, 77, 600);
    assert.equal(blocked.added, false);
    assert.equal(blocked.reason, "optout"); // استباقي: أوقف نفسه قبل أي إدراج — فلا يُدرج أصلًا
  });
  test("توافق التخزين: سجل بخطوة إيقاف جديدة يمر عبر normalizeStore سالمًا", () => {
    let { store, list } = B.createList(B.newStore(), "عملاء", 1);
    store = B.addMember(store, list.id, 11, 2).store;
    store = B.applyStopRequest(store, 11, 3).store;
    const norm = B.normalizeStore(store);
    assert.ok(norm);
    assert.equal(norm.optOut[11], 3);
    assert.equal(norm.lists[0].members.length, 1);
  });
});
