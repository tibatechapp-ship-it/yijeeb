"use strict";
/* ============================================================
   اختبارات F4-ت25: الإشعارات المجمعة — تجميع نافذة قصيرة في ملخص واحد
   (وحدة نقية بغرافة زمنية محقونة — بلا شبكة)
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const os = require("node:os");
const fs = require("node:fs");
const path = require("node:path");
// P0 (مراجعة 2026-12-20): عزل بيانات الاختبار — push.js يحمل db.js بـDATA_DIR
// الافتراضي فكان التشغيل المتعاقب بالوضعين (عادي ثم مشفر) يلوث server/data
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-push-unit-"));
const push = require("../push.js");

function makeHarness() {
  const sent = [];
  const pending = [];
  const sendFn = async (userId, payload) => { sent.push({ userId, payload }); };
  const setTimeoutFn = (fn, ms) => { pending.push({ fn, ms }); return { unref() {} }; };
  return { sent, pending, sendFn, setTimeoutFn };
}

describe("F4-ت25: الإشعارات المجمعة", () => {
  test.beforeEach(() => push._resetBatchState());

  test("رسالة واحدة خلال النافذة = إشعار واحد بلا عدد", async () => {
    const h = makeHarness();
    const p = push.queueBatched(7, { title: "يجيب", body: "رسالة جديدة", data: {} }, { sendFn: h.sendFn, setTimeoutFn: h.setTimeoutFn, windowMs: 1000 });
    assert.equal(h.sent.length, 0, "لا إرسال قبل انقضاء النافذة");
    assert.equal(h.pending.length, 1);
    await h.pending[0].fn();
    const r = await p;
    assert.equal(h.sent.length, 1);
    assert.equal(h.sent[0].payload.body, "رسالة جديدة");
    assert.equal(r.batched, false);
  });

  test("ثلاث رسالات لنفس المستخدم خلال النافذة = ملخص واحد بعدد (3)", async () => {
    const h = makeHarness();
    const p1 = push.queueBatched(7, { title: "يجيب", body: "رسالة جديدة", data: { tk: "a" } }, { sendFn: h.sendFn, setTimeoutFn: h.setTimeoutFn, windowMs: 1000 });
    push.queueBatched(7, { title: "يجيب", body: "رسالة جديدة", data: { tk: "b" } }, { sendFn: h.sendFn, setTimeoutFn: h.setTimeoutFn, windowMs: 1000 });
    const p3 = push.queueBatched(7, { title: "يجيب", body: "رسالة جديدة", data: { tk: "c" } }, { sendFn: h.sendFn, setTimeoutFn: h.setTimeoutFn, windowMs: 1000 });
    assert.equal(h.pending.length, 1, "مؤقت واحد فقط");
    await h.pending[0].fn();
    const r = await Promise.all([p1, p3]);
    assert.equal(h.sent.length, 1, "إرسال واحد لا ثلاثة");
    assert.equal(h.sent[0].payload.body.includes("(3)"), true, "body=" + h.sent[0].payload.body);
    // آخر حمولة تحمل أحدث بيانات التوجيه (tk الأخير)
    assert.equal(h.sent[0].payload.data.tk, "c");
    assert.equal(r[0].batched, true);
    assert.equal(r[0].count, 3);
  });

  test("مستخدمان مختلفان = نافذتان مستقلتان وإرسالان منفصلان", async () => {
    const h = makeHarness();
    push.queueBatched(1, { title: "t", body: "b", data: {} }, { sendFn: h.sendFn, setTimeoutFn: h.setTimeoutFn, windowMs: 1000 });
    push.queueBatched(2, { title: "t", body: "b", data: {} }, { sendFn: h.sendFn, setTimeoutFn: h.setTimeoutFn, windowMs: 1000 });
    assert.equal(h.pending.length, 2);
    await h.pending[0].fn();
    await h.pending[1].fn();
    assert.equal(h.sent.length, 2);
    assert.deepEqual(h.sent.map((s) => s.userId).sort(), [1, 2]);
  });

  test("windowMs=0 يعطل التجميع — إرسال فوري", async () => {
    const h = makeHarness();
    await push.queueBatched(9, { title: "t", body: "b", data: {} }, { sendFn: h.sendFn, setTimeoutFn: h.setTimeoutFn, windowMs: 0 });
    assert.equal(h.sent.length, 1, "فوري");
    assert.equal(h.pending.length, 0, "بلا مؤقت");
  });

  test("فشل الإرسال لا ينهار — الوسم يُحل بسلامة", async () => {
    const h = makeHarness();
    const failing = async () => { throw new Error("gateway down"); };
    const p = push.queueBatched(5, { title: "t", body: "b", data: {} }, { sendFn: failing, setTimeoutFn: h.setTimeoutFn, windowMs: 1000 });
    await h.pending[0].fn();
    const r = await p;
    assert.ok(r && r.count === 1);
  });
});
