"use strict";
/* ============================================================
   اختبارات وحدة ADR-010 ت1+ت2 — server/scaling.js
   بلا REDIS_URL: التوسع معطل والسلوك الافتراضي محفوظ حرفيًا.
   مع REDIS_URL غير قابل للوصول: فشل إقلاع صريح لا صمت.
   بوابة النسختين الحقيقية في tests/scaling-redis.test.js (خط CI مستقل).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const scaling = require("../scaling");

function withoutRedis(fn) {
  const prev = process.env.REDIS_URL;
  delete process.env.REDIS_URL;
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      if (prev !== undefined) process.env.REDIS_URL = prev;
      else delete process.env.REDIS_URL;
      return scaling.shutdown();
    });
}

test("بلا REDIS_URL: التوسع معطل — لا محول ولا مخزن مشترك", () => withoutRedis(async () => {
  assert.equal(scaling.scalingEnabled(), false);
  assert.equal(scaling.makeLimiterStore("auth"), undefined);
  const logs = [];
  const fakeLog = { log: (m) => logs.push(m), error: () => {} };
  const res = await scaling.attachAdapter({}, fakeLog);
  assert.equal(res, null, "attachAdapter يعيد null بلا إعداد — بلا تغيير سلوك");
  assert.ok(logs.some((m) => String(m).includes("REDIS_URL")), "يُعلن حالة النسخة الواحدة صراحة");
}));

test("REDIS_URL غير قابل للوصول: attachAdapter يرفض بوضوح (فشل إقلاع لا صمت)", () => {
  const prev = process.env.REDIS_URL;
  process.env.REDIS_URL = "redis://127.0.0.1:1";
  return scaling.attachAdapter({}, { log: () => {}, error: () => {} })
    .then(
      () => assert.fail("كان يجب الرفض — المنفذ 1 لا يخدم redis"),
      (e) => assert.ok(e, "الرفض يحمل خطأ الاتصال")
    )
    .finally(() => {
      if (prev !== undefined) process.env.REDIS_URL = prev;
      else delete process.env.REDIS_URL;
      return scaling.shutdown();
    });
});

test("shutdown يحسم بلا عملاء وبلا رمي", async () => {
  await scaling.shutdown();
});
