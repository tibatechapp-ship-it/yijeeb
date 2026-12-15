"use strict";
/* ============================================================
   اختبارات ن11 — بث تجميعي مشفر بضوابط سبام صارمة (app/broadcast.js)
   ت1 القوائم: إنشاء/حذف بسقف 5 وأسماء نظيفة
   ت2 الأعضاء: إضافة/إزالة + حد 50 + تكرار + معرفات شاذة
   ت3 موافقة المستلم: «طلب إيقاف» يمنع الإضافة والبث ويُحترم محليًا
   ت4 planSend: الأعضاء يُحلون لمحادثات DM بمفتاح — الغائب والإيقاف يُعدان
   ت5 تهدئة القائمة canSend + recordSend
   ت6 نافذة حد الإرسال gateWindow: 20/دقيقة وwaitMs دقيقة
   ت7 composeText: قصّ ونظف واحد ورفض الغريب
   ت8 normalizeStore: السجل التالف يرفض كله بلا رمي — لا إسقاط صامت لحقل
   ت9 خاصية fast-check: الشواذ لا ترمي والنافذة لا تتجاوز سقفها أبدًا
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const fc = require("fast-check");
const B = require("../../app/broadcast.js");

const dmConv = (id, over = {}) => ({ id, type: "dm", peerPublicKey: "PK" + id, ...over });

describe("ت1: القوائم — إنشاء وحذف بسقف", () => {
  test("إنشاء باسم نظيف مع قصّ، والرفض للفاسد والفارغ والطابع الشاذ", () => {
    const r = B.createList(B.newStore(), "  عملاء البوفية  ", 1000);
    assert.ok(r.list);
    assert.equal(r.list.name, "عملاء البوفية");
    assert.deepEqual(r.list.members, []);
    for (const bad of ["", "   ", null, undefined, 42, "x".repeat(B.NAME_MAX + 1)]) {
      assert.equal(B.createList(B.newStore(), bad, 1000).list, null, String(bad).slice(0, 8));
    }
    assert.equal(B.createList(B.newStore(), "قائمة", NaN).list, null);
  });
  test("سقف 5 قوائم يرفض السادسة صمتًا", () => {
    let store = B.newStore();
    for (let i = 0; i < B.LIST_CAP; i++) store = B.createList(store, "ق" + i, i).store;
    const r = B.createList(store, "السادسة", 99);
    assert.equal(r.list, null);
    assert.equal(r.store.lists.length, B.LIST_CAP);
  });
  test("حذف قائمة يمحو تهدئتها أيضًا", () => {
    let { store, list } = B.createList(B.newStore(), "عملاء", 1);
    store = B.recordSend(store, list.id, 2).store;
    const r = B.deleteList(store, list.id);
    assert.equal(r.removed, true);
    assert.ok(!(list.id in r.store.sent), "التهدئة حذفت مع القائمة");
    assert.equal(B.deleteList(r.store, "nope").removed, false);
    assert.equal(B.deleteList(r.store, null).removed, false);
  });
});

describe("ت2: الأعضاء — حد وتكرار ومعرفات", () => {
  test("إضافة وإزالة والتكرار مرفوض ومعرفات شاذة مرفوضة", () => {
    let { store, list } = B.createList(B.newStore(), "عملاء", 1);
    store = B.addMember(store, list.id, "c1", 2).store;
    const dup = B.addMember(store, list.id, "c1", 3);
    assert.equal(dup.added, false);
    assert.equal(dup.reason, "dup");
    assert.equal(B.addMember(store, list.id, "undefined", 3).added, false);
    assert.equal(B.addMember(store, list.id, "null", 3).added, false);
    assert.equal(B.addMember(store, list.id, "", 3).added, false);
    assert.equal(B.addMember(store, list.id, null, 3).added, false);
    assert.equal(B.addMember(store, "no-list", "c2", 3).added, false);
    assert.equal(B.addMember(store, null, "c2", 3).added, false);
    const rm = B.removeMember(store, list.id, "c1");
    assert.equal(rm.removed, true);
    assert.equal(rm.store.lists[0].members.length, 0);
    assert.equal(B.removeMember(store, list.id, "ghost").removed, false);
  });
  test("سقف 50 عضوًا يرفض الواحد والخمسين", () => {
    let { store, list } = B.createList(B.newStore(), "كبيرة", 1);
    for (let i = 0; i < B.MEMBER_CAP; i++) store = B.addMember(store, list.id, "c" + i, 2).store;
    const r = B.addMember(store, list.id, "over", 3);
    assert.equal(r.added, false);
    assert.equal(r.reason, "cap");
    assert.equal(r.store.lists[0].members.length, B.MEMBER_CAP);
  });
});

describe("ت3: موافقة المستلم — طلب الإيقاف", () => {
  test("من طلبه: يُمنع إعادة إدراجه ويُخطأ من أي قائمة قديمة", () => {
    let { store, list } = B.createList(B.newStore(), "عملاء", 1);
    store = B.addMember(store, list.id, "c1", 2).store;
    const r = B.optOutSet(store, "c1", 100);
    assert.equal(r.changed, true);
    assert.equal(B.isOptedOut(r.store, "c1"), true);
    const re = B.addMember(r.store, list.id, "c1", 200);
    assert.equal(re.added, false);
    assert.equal(re.reason, "optout");
    const clear = B.optOutClear(r.store, "c1");
    assert.equal(clear.changed, true);
    assert.equal(B.isOptedOut(clear.store, "c1"), false);
    // المعرفات الشاذة لا تغيّر شيئًا
    assert.equal(B.optOutSet(store, "null", 1).changed, false);
    assert.equal(B.optOutSet(store, "", 1).changed, false);
    assert.equal(B.optOutSet(store, "c9", NaN).changed, false);
    assert.equal(B.optOutClear(store, "ghost").changed, false);
    assert.equal(B.optOutClear(store, null).changed, false);
  });
});

describe("ت4: planSend — خطة البث", () => {
  const convs = [
    dmConv("c1"),
    dmConv("c2"),
    dmConv("c3", { type: "group" }),      // ليست DM
    dmConv("c4", { peerPublicKey: null }), // بلا مفتاح طرف
  ];
  test("المستهدفون فقط DM بمفتاح، والغائب والإيقاف يُعدان", () => {
    let { store, list } = B.createList(B.newStore(), "عملاء", 1);
    for (const c of ["c1", "c2", "c3", "c4", "ghost"]) store = B.addMember(store, list.id, c, 2).store;
    const plan = B.planSend(store, list.id, convs, 10);
    assert.deepEqual(plan.targets.map((t) => String(t.id)), ["c1", "c2"]);
    assert.equal(plan.missing, 3, "المجموعة والبلا مفتاح والغائب");
    assert.equal(plan.skippedOptOut, 0);
    // طلب إيقاف يعادل واحدًا منهم
    store = B.optOutSet(store, "c2", 3).store;
    const plan2 = B.planSend(store, list.id, convs, 10);
    assert.deepEqual(plan2.targets.map((t) => String(t.id)), ["c1"]);
    assert.equal(plan2.skippedOptOut, 1);
  });
  test("قائمة مفقودة أو محادثات فاسدة تعود خطة فارغة بلا رمي", () => {
    const plan = B.planSend(B.newStore(), "nope", convs, 1);
    assert.deepEqual(plan.targets, []);
    const plan2 = B.planSend(B.newStore(), "nope", null, 1);
    assert.deepEqual(plan2.targets, []);
    assert.deepEqual(B.planSend(null, null, null, 1).targets, []);
  });
});

describe("ت5: تهدئة القائمة", () => {
  test("بث أخير حديث يُجّل مع waitMs دقيقة، وفائه يفتح البث", () => {
    let { store, list } = B.createList(B.newStore(), "عملاء", 1);
    assert.equal(B.canSend(store, list.id, 1000).ok, true);
    store = B.recordSend(store, list.id, 10_000).store;
    const g1 = B.canSend(store, list.id, 10_000 + B.COOLDOWN_MS - 1);
    assert.equal(g1.ok, false);
    assert.equal(g1.waitMs, 1);
    const g2 = B.canSend(store, list.id, 10_000 + B.COOLDOWN_MS);
    assert.equal(g2.ok, true);
    assert.equal(g2.waitMs, 0);
    // قائمة أخرى بلا تهدئة تُبث فورًا
    const { store: s2, list: l2 } = B.createList(store, "أخرى", 1);
    assert.equal(B.canSend(s2, l2.id, 10_001).ok, true);
    assert.equal(B.recordSend(store, "nope", 1).recorded, false);
    assert.equal(B.recordSend(store, list.id, NaN).recorded, false);
  });
});

describe("ت6: نافذة حد الإرسال", () => {
  test("20 رسالة في الدقيقة، والواحدة والعشرون تنتظر", () => {
    const now = 1_000_000;
    const full = Array.from({ length: B.WINDOW_MAX }, (_, i) => now - 1000 * i);
    const g1 = B.gateWindow(full, now);
    assert.equal(g1.ok, false);
    assert.ok(g1.waitMs >= 1 && g1.waitMs <= B.WINDOW_MS);
    const g2 = B.gateWindow(full.slice(1), now);
    assert.equal(g2.ok, true);
    assert.equal(g2.kept.length, B.WINDOW_MAX - 1);
    // القديم خارج النافذة يُنسى تلقائيًا
    const stale = Array.from({ length: B.WINDOW_MAX }, () => now - B.WINDOW_MS - 1);
    assert.equal(B.gateWindow(stale, now).ok, true);
    assert.equal(B.gateWindow([], now).kept.length, 0);
  });
});

describe("ت7: composeText", () => {
  test("قصّ إلى الحد ونظف الطرفين ورفض الفارغ والغريب", () => {
    assert.equal(B.composeText("  مرحلة  "), "مرحلة");
    assert.equal(B.composeText("x".repeat(2000)).length, B.MSG_MAX);
    assert.equal(B.composeText(""), null);
    assert.equal(B.composeText("   "), null);
    assert.equal(B.composeText(null), null);
    assert.equal(B.composeText(42), null);
    assert.equal(B.composeText({ x: 1 }), null);
  });
});

describe("ت8: normalizeStore — التالف يرفض كله", () => {
  test("الشكل السليم يعود مطابقًا والتالف بكل أشكاله يرفض بلا رمي", () => {
    const good = {
      lists: [{ id: "b1", name: "عملاء", ts: 1, members: ["c1", "c2"] }],
      optOut: { c9: 5 }, sent: { b1: 7 }, seq: 3,
    };
    const n = B.normalizeStore(good);
    assert.equal(n.lists[0].members.length, 2);
    assert.equal(n.optOut.c9, 5);
    assert.equal(n.sent.b1, 7);
    const bads = [
      null, undefined, 42, "x", [], {},
      { lists: "no" }, { lists: [] }, { lists: [], optOut: [] },
      { lists: [], optOut: {} }, { lists: [], optOut: {}, sent: [] },
      { lists: [{ id: "", name: "س", ts: 1, members: [] }] },
      { lists: [{ id: "b1", name: "", ts: 1, members: [] }] },
      { lists: [{ id: "b1", name: "س", ts: NaN, members: [] }] },
      { lists: [{ id: "b1", name: "س", ts: 1, members: "no" }] },
      { lists: [{ id: "b1", name: "س", ts: 1, members: [null] }] },
      { lists: [{ id: "b1", name: "س", ts: 1, members: ["undefined"] }] },
      { lists: [{ id: "b1", name: "س", ts: 1, members: ["c1", "c1"] }] },
      { lists: [{ id: "b1", name: "س", ts: 1, members: Array(B.MEMBER_CAP + 1).fill("c") }] },
      { lists: [], optOut: { "": 1 } }, { lists: [], optOut: { c: "x" } },
      { lists: [], optOut: {}, sent: { "": 1 } }, { lists: [], optOut: {}, sent: { b: "x" } },
    ];
    for (const b of bads) assert.equal(B.normalizeStore(b), null, b === undefined ? "undefined" : JSON.stringify(b).slice(0, 40));
  });
});

describe("ت9: خصائص fast-check", () => {
  test("أي مدخلات شاذة لا ترمي أبدًا عبر كل الدوال", () => {
    fc.assert(fc.property(fc.jsonValue(), fc.jsonValue(), fc.jsonValue(), fc.integer({ min: 0, max: 1e12 }), (s, id, c, ts) => {
      const norm = B.normalizeStore(s);
      if (norm !== null) assert.ok(Array.isArray(norm.lists));
      const r = B.createList(s, id, ts);
      assert.ok(r.store && typeof r.store.lists === "object");
      B.addMember(r.store, id, c, ts);
      B.removeMember(r.store, id, c);
      B.optOutSet(r.store, c, ts);
      B.planSend(r.store, id, [c], ts);
      B.canSend(r.store, id, ts);
      B.recordSend(r.store, id, ts);
      B.gateWindow(c, ts);
      B.composeText(c);
      B.isOptedOut(r.store, c);
    }), { numRuns: 300 });
  });
  test("النافذة لا تتجاوز سقفها أبدًا وأي طوابع تلتف إلى المسموح", () => {
    fc.assert(fc.property(
      fc.array(fc.integer({ min: 0, max: 1e12 }), { maxLength: 80 }),
      fc.integer({ min: 1, max: 1e12 }),
      (stamps, now) => {
        const g = B.gateWindow(stamps, now);
        assert.ok(g.kept.length <= B.WINDOW_MAX);
        assert.ok(g.ok === (g.kept.length < B.WINDOW_MAX));
      }
    ), { numRuns: 200 });
  });
});

// جولة 2026-12-16 — درس fast-check: "valueOf" in optOut كان يبدو طلب إيقاف ظليًا
describe("تحصين فئة النموذج الأولي (جولة 2026-12-16)", () => {
  test("معرف موروث لا يبدو مسجل طلب إيقاف ويُضاف كعضو عادي", () => {
    const store = B.newStore();
    for (const ghost of ["valueOf", "constructor", "hasOwnProperty"]) {
      assert.equal(B.isOptedOut(store, ghost), false, ghost);
      let { store: s2, list } = B.createList(store, "عملاء", 1);
      const r = B.addMember(s2, list.id, ghost, 2);
      assert.equal(r.added, true, ghost);
      const plan = B.planSend(r.store, list.id, [{ id: ghost, type: "dm", peerPublicKey: "PK" }], 3);
      assert.equal(plan.targets.length, 1, ghost + " مستهدف عادي");
      assert.equal(plan.skippedOptOut, 0);
    }
  });
  test("طلب إيقاف حقيقي بمعرف حساس يعمل ويمنع البث", () => {
    let { store, list } = B.createList(B.newStore(), "عملاء", 1);
    store = B.addMember(store, list.id, "__proto__", 2).store;
    store = B.optOutSet(store, "__proto__", 3).store;
    assert.equal(B.isOptedOut(store, "__proto__"), true);
    const plan = B.planSend(store, list.id, [{ id: "__proto__", type: "dm", peerPublicKey: "PK" }], 4);
    assert.deepEqual(plan.targets, []);
    assert.equal(plan.skippedOptOut, 1);
    const re = B.addMember(store, list.id, "__proto__", 5);
    assert.equal(re.reason, "optout");
  });
});

// درس CI الأحمر (تشغيل 2026-12-15T21:56Z على d30aa04): الخاصية العشوائية فشلت بعد 94
// تشغيلًا بمثال مضاد [0,null,[[{"toString":null}]],0] — String(id||"") و Number(مصفوفة
// تحتوي {toString:null}) يرميان "Cannot convert object to primitive value". الاختبار
// هنا حتمي بالمثال المضاد نفسه (بلا بذرة عشوائية) فلا يعود الأخضر حظًا.
describe("انحدار مثال CI المضاد (جولة 2026-12-16)", () => {
  const bad = { toString: null };
  test("المثال المضاد الحتمي عبر كل الدوال — لا رمي أبدًا", () => {
    const norm = B.normalizeStore({ lists: [{ id: "b1", name: "س", ts: 1, members: [bad] }] });
    assert.equal(norm, null, "عضو شاذ يُسقط السجل بلا رمي");
    const cr = B.createList({}, bad, 5);
    assert.ok(cr.store && cr.list === null);
    const am = B.addMember(cr.store, bad, bad, 5);
    assert.equal(am.added, false);
    B.removeMember(cr.store, bad, bad);
    B.optOutSet(cr.store, bad, 5);
    B.isOptedOut(cr.store, bad);
    const ps = B.planSend(cr.store, bad, [{ id: bad, type: "dm", peerPublicKey: "p" }], 5);
    assert.deepEqual(ps.targets, []);
    assert.ok(B.canSend(cr.store, bad, 5).ok === true);
    const rs = B.recordSend(cr.store, bad, 5);
    assert.equal(rs.recorded, false, "تهدئة لا تُصنع لمعرف شاذ");
    const gw = B.gateWindow([[bad], bad, "5", 5], 10);
    assert.deepEqual(gw.kept, [5, 5], "النص الرقمي والعدد يمران والكائن الشاذ يُسقط");
    assert.equal(B.composeText(bad), null);
    const dl = B.deleteList({ lists: [{ id: "b1", name: "س", ts: 1, members: [] }] }, bad);
    assert.equal(dl.removed, false);
  });
  test("معرف رقمي 0 يعمل عبر findList/recordSend/canSend بلا التباس القيمة الشاذة", () => {
    let { store, list } = B.createList(B.newStore(), "س", 1);
    store = B.addMember(store, list.id, 0, 2).store;
    const plan = B.planSend(store, list.id, [{ id: 0, type: "dm", peerPublicKey: "p" }], 3);
    assert.equal(plan.targets.length, 1, "العضو الرقمي 0 يُحل لمحادثته");
    const rs = B.recordSend(store, list.id, 4);
    assert.equal(rs.recorded, true);
    assert.equal(B.canSend(rs.store, list.id, 4).ok, false, "تهدئة مضبوطة");
  });
});
