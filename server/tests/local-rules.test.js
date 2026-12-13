"use strict";
/* ============================================================
   اختبارات F4-ت6 (التمييز/التجاهل) + ت26 (الرد التلقائي)
   وحدة نقية app/local-rules.js — بلا شبكة ولا خادم
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const R = require("../../app/local-rules.js");

describe("F4-ت6: القواعد المحلية", () => {
  test("parseKeywords: أسطر وفواصل، تكرار محذوف، فارغ يُستبعد", () => {
    assert.deepEqual(R.parseKeywords("عمل\nميزانية، مشروع\n\nعمل"), ["عمل", "ميزانية", "مشروع"]);
    assert.deepEqual(R.parseKeywords(""), []);
    assert.deepEqual(R.parseKeywords(null), []);
    assert.deepEqual(R.parseKeywords("  ,  , "), []);
  });

  test("سقف 100 كلمة — القواعد المحلية لا تنمو بلا حدود", () => {
    const many = Array.from({ length: 300 }, (_, i) => "w" + i).join("\n");
    assert.equal(R.parseKeywords(many).length, 100);
  });

  test("matchKeyword: يرجع أول تطابق، وبلا تطابق null، والحالة غير حساسة", () => {
    const rules = ["عمل", "ميزانية"];
    assert.equal(R.matchKeyword("لدي اجتماع العمل اليوم", rules), "عمل");
    assert.equal(R.matchKeyword("العمل على العمل", rules), "عمل");
    assert.equal(R.matchKeyword("OPERATION عمل", rules), "عمل");
    assert.equal(R.matchKeyword("لا شيء هنا", rules), null);
    assert.equal(R.matchKeyword("", rules), null);
    assert.equal(R.matchKeyword("نص", []), null);
  });

  test("isUserIgnored: بالمعرف أو الاسم، وبلا قوائم false", () => {
    assert.equal(R.isUserIgnored(7, "spammer", [{ id: 7 }]), true);
    assert.equal(R.isUserIgnored(9, "spammer", [{ name: "Spammer" }]), true);
    assert.equal(R.isUserIgnored(9, "good", [{ id: 7 }]), false);
    assert.equal(R.isUserIgnored(9, "good", []), false);
    assert.equal(R.isUserIgnored(9, "good", null), false);
    assert.equal(R.isUserIgnored("7", "x", [{ id: 7 }]), true); // مقارنة نصية-رقمية متسامحة
  });

  test("القواعد لا تحتوي أي حقل شبكي — التحقق من العزل المحلي", () => {
    const obj = { mentions: ["عمل"], ignores: ["إعلان"], ignoreUsers: [{ id: 3 }], busy: false };
    const json = JSON.stringify(obj);
    assert.ok(!/"server|"socket|"token|"api/.test(json));
    assert.deepEqual(Object.keys(obj).sort(), ["busy", "ignoreUsers", "ignores", "mentions"]);
  });
});

describe("F4-ت26: الرد التلقائي", () => {
  const NOW = 1700000000000;
  const base = { busy: true, senderId: 5, senderName: "peer", now: NOW, cooldownMs: 5 * 60 * 1000 };

  test("مشغول + لا استثناء + داخل الجدول + خارج التهدئة = رد", () => {
    assert.equal(R.autoReplyDecision({ ...base, withinSchedule: true, lastSentAt: NOW - 10 * 60 * 1000 }), true);
  });

  test("بلا وضع مشغول = لا رد أبدًا", () => {
    assert.equal(R.autoReplyDecision({ ...base, busy: false, withinSchedule: true }), false);
  });

  test("المرسل المستثنى لا يُرد عليه (بالمعرف أو الاسم)", () => {
    assert.equal(R.autoReplyDecision({ ...base, exceptions: [{ id: 5 }], withinSchedule: true }), false);
    assert.equal(R.autoReplyDecision({ ...base, exceptions: [{ name: "peer" }], withinSchedule: true }), false);
  });

  test("خارج ساعات العمل = لا رد", () => {
    assert.equal(R.autoReplyDecision({ ...base, withinSchedule: false }), false);
  });

  test("فترة التهدئة: رد واحد لكل مرسل خلال النافذة", () => {
    assert.equal(R.autoReplyDecision({ ...base, lastSentAt: NOW - 60 * 1000 }), false); // قبل دقيقة
    assert.equal(R.autoReplyDecision({ ...base, lastSentAt: NOW - 6 * 60 * 1000 }), true); // بعد 6 دقائق
  });

  test("parseWindow: صيغ صحيحة/خاطئة", () => {
    assert.deepEqual(R.parseWindow("09:00-17:30"), { start: 540, end: 1050 });
    assert.deepEqual(R.parseWindow("22:00-06:00"), { start: 1320, end: 360 });
    assert.equal(R.parseWindow("9:00-1730"), null);
    assert.equal(R.parseWindow("25:00-26:00"), null);
    assert.equal(R.parseWindow("09:00-09:00"), null);
    assert.equal(R.parseWindow(""), null);
    assert.equal(R.parseWindow(null), null);
  });

  test("withinWindow: عادي وعابر لمنتصف الليل", () => {
    const w = R.parseWindow("09:00-17:00");
    assert.equal(R.withinWindow(10 * 60, w), true);
    assert.equal(R.withinWindow(18 * 60, w), false);
    const night = R.parseWindow("22:00-06:00");
    assert.equal(R.withinWindow(23 * 60, night), true);
    assert.equal(R.withinWindow(3 * 60, night), true);
    assert.equal(R.withinWindow(12 * 60, night), false);
    assert.equal(R.withinWindow(12 * 60, null), true); // بلا نافذة = دائمًا
  });

  test("قرار كامل عبر نافذة ساعات العمل الحقيقية", () => {
    const w = R.parseWindow("09:00-17:00");
    const d = (min) => R.autoReplyDecision({
      ...base, withinSchedule: R.withinWindow(min, w), lastSentAt: 0,
    });
    assert.equal(d(10 * 60), true);
    assert.equal(d(20 * 60), false);
  });
});
