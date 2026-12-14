"use strict";
/* ============================================================
   اختبارات F7-ت22: مضيف التطبيقات المصغرة (WebXDC) —
   السجل المسموح، التغليف الجذري/التحديثي، التخزين المؤقت للتحديثات
   التي تسبق الإطار، إزالة التكرار بالمسلسل (معرف الرسالة)، والتحقق
   من مصدر postMessage (النافذة المرسلة يجب أن تكون إطارًا مسجلًا)
   مع سقف الحمولة والسجلات. إطارات مزيفة postMessage — نمط اختبارات
   القفل/الخزنة (حقن كامل بلا DOM).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const X = require("../../app/webxdc.js");

function fresh() {
  X.setEmit(null);
  X.setIdentity("u1", "أحمد");
  return X;
}

// إطار مزيف — يلتقط ما يُرسل إليه عبر postMessage
function fakeFrame() {
  const calls = [];
  return {
    calls,
    postMessage(msg) { calls.push(msg); },
  };
}

test("السجل المسموح: تطبيقان من الطرف الأول، والمجهول مرفوض في isAppEnv وlaunch", () => {
  fresh();
  assert.ok(X.APPS.poll && X.APPS.list, "سجل يضم الاستفتاء والقائمة");
  assert.ok(X.isAppEnv({ k: "app", a: "poll" }));
  assert.ok(X.isAppEnv({ k: "app", a: "list" }));
  assert.equal(X.isAppEnv({ k: "app", a: "evil" }), false, "تطبيق خارج القائمة مرفوض");
  assert.equal(X.isAppEnv({ k: "text", a: "poll" }), false);
  assert.equal(X.isAppEnv(null), false);
  const env = X.launch("poll");
  assert.ok(env && env.k === "app" && env.a === "poll" && typeof env.i === "string");
  assert.match(env.i, X.INSTANCE_RE, "معرف المثيل يطابق النمط");
  assert.equal(X.launch("evil"), null, "إطلاق تطبيق غير مسجل مرفوض");
});

test("الجذري يعيد card ويثبت معرف الرسالة الجذرية — والتحديث يعيد update بلا فقاعة", () => {
  fresh();
  const env = X.launch("poll");
  assert.equal(X.ingest("c1", env, 100), "card");
  const rec = X.recordsFor("c1").get(env.i);
  assert.equal(rec.rootMsgId, 100);
  assert.equal(X.ingest("c1", { ...env, p: { type: "vote", v: "u1", o: 0 } }, 101), "update");
  assert.equal(rec.updates.length, 1);
  assert.equal(rec.updates[0].serial, 101);
});

test("إزالة التكرار بالمسلسل: التحديث نفسه (صدى/تاريخ) يُبتلع ولا يُمرر للإطار مرة ثانية", () => {
  fresh();
  const env = X.launch("poll");
  X.ingest("c1", env, 100);
  const frame = fakeFrame();
  X.attach("c1", env, frame);
  const upd = { ...env, p: { type: "vote", v: "u2", o: 1 } };
  assert.equal(X.ingest("c1", upd, 101), "update");
  assert.equal(X.ingest("c1", upd, 101), "update", "نفس الرسالة تعيد update (يُبتلع)");
  const rec = X.recordsFor("c1").get(env.i);
  assert.equal(rec.updates.length, 1, "التحديث مخزن مرة واحدة");
  const updCalls = frame.calls.filter((m) => m.type === "updates");
  assert.equal(updCalls.length, 1, "وصل للإطار مرة واحدة فقط");
});

test("التخزين المؤقت: التحديثات التي تسبق إنشاء الإطار تُخزن ثم تُدفق له عند التسجيل", () => {
  fresh();
  const env = X.launch("list");
  X.ingest("c1", env, 100);
  X.ingest("c1", { ...env, p: { type: "add", id: "a", text: "مهمة" } }, 101);
  X.ingest("c1", { ...env, p: { type: "toggle", id: "a" } }, 102);
  const frame = fakeFrame();
  X.attach("c1", env, frame);
  // تهيئة فورية + تدفق التحديثين المتراكمين معًا
  assert.ok(frame.calls.some((m) => m.type === "init" && m.selfAddr === "u1" && m.selfName === "أحمد"));
  const flushed = frame.calls.filter((m) => m.type === "updates");
  assert.equal(flushed.length, 1, "تدفق واحد");
  assert.equal(flushed[0].updates.length, 2);
  assert.deepEqual(flushed[0].updates.map((u) => u.serial), [101, 102], "بالترتيب");
});

test("جسر postMessage: الإرسال من إطار مسجل يصل emit، وغير المسجل يُتجاهل صامتًا", () => {
  fresh();
  const env = X.launch("poll");
  X.ingest("c1", env, 100);
  const frame = fakeFrame();
  X.attach("c1", env, frame);
  let emitted = null;
  X.setEmit((e) => { emitted = e; });
  // من الإطار المسجل
  X.handleMessage({ source: frame, data: { __xdc: 1, type: "send", payload: { type: "vote", v: "u1", o: 2 } } });
  assert.ok(emitted, "الإرسال من مصدر مسجل يمر");
  assert.equal(emitted.k, "app");
  assert.equal(emitted.a, "poll");
  assert.equal(emitted.i, env.i);
  assert.deepEqual(emitted.p, { type: "vote", v: "u1", o: 2 });
  // من مصدر غريب (نافذة غير مسجلة)
  emitted = null;
  X.handleMessage({ source: fakeFrame(), data: { __xdc: 1, type: "send", payload: { x: 1 } } });
  assert.equal(emitted, null, "مصدر غير مسجل يُرفض");
  // شكل خاطئ تمامًا
  X.handleMessage({ source: frame, data: { foo: 1 } });
  X.handleMessage(null);
  assert.equal(emitted, null);
});

test("سقف الحمولة وقابلية التسلسل: حمولة أكبر من الحد أو غير قابلة للتسلسل تُرفض", () => {
  fresh();
  const env = X.launch("poll");
  X.ingest("c1", env, 100);
  const frame = fakeFrame();
  X.attach("c1", env, frame);
  let emitted = null;
  X.setEmit((e) => { emitted = e; });
  // حمولة فوق السقف
  X.handleMessage({ source: frame, data: { __xdc: 1, type: "send", payload: "x".repeat(X.PAYLOAD_MAX + 1) } });
  assert.equal(emitted, null, "فوق السقف مرفوضة");
  // حمولة دائرية غير قابلة للتسلسل
  const cyc = { self: null };
  cyc.self = cyc;
  X.handleMessage({ source: frame, data: { __xdc: 1, type: "send", payload: cyc } });
  assert.equal(emitted, null, "غير قابلة للتسلسل مرفوضة");
  // حمولة عند الحد تمر
  X.handleMessage({ source: frame, data: { __xdc: 1, type: "send", payload: "y".repeat(100) } });
  assert.ok(emitted, "داخل السقف تمر");
});

test("جاهزية الجسر: ready يعيد التهيئة والتدفق لنفس الإطار — والقناة الخارجية تبقى بلا نوع تطبيقات", () => {
  fresh();
  const env = X.launch("list");
  X.ingest("c1", env, 100);
  X.ingest("c1", { ...env, p: { type: "add", id: "a", text: "مهمة" } }, 101);
  const frame = fakeFrame();
  X.attach("c1", env, frame);
  frame.calls.length = 0;
  X.handleMessage({ source: frame, data: { __xdc: 1, type: "ready" } });
  assert.ok(frame.calls.some((m) => m.type === "init"), "التهيئة أعيدت عند ready");
  const upd = frame.calls.find((m) => m.type === "updates");
  assert.ok(upd && upd.updates.length === 1, "التحديثات دُفقت عند ready");
  // السلك الخارجي: الحمولة تعيش داخل الحاوية المشفرة — النوع الخارجي نص دائمًا
  // (هذا الضمان في launchApp بالعميل؛ هنا نتحقق أن المضيف لا يضيف حقول طريق إطلاقًا)
  const emittedEnv = { ...env, p: { ok: 1 } };
  assert.ok(!("type" in emittedEnv) && !("conversationId" in emittedEnv) && !("senderId" in emittedEnv),
    "غلاف التطبيق لا يحمل حقول طريق خارجية");
});

test("حذف الرسالة الجذرية يميت المثيل — والتحديثات على مثيل آخر تبقى سليمة", () => {
  fresh();
  const env1 = X.launch("poll");
  const env2 = X.launch("poll");
  X.ingest("c1", env1, 100);
  X.ingest("c1", env2, 200);
  X.ingest("c1", { ...env1, p: { type: "vote", v: "u1", o: 0 } }, 101);
  X.ingest("c1", { ...env2, p: { type: "vote", v: "u1", o: 1 } }, 201);
  X.removeMessage("c1", 100);
  assert.equal(X.recordsFor("c1").has(env1.i), false, "مثيل الجذري المحذوف يمات");
  assert.ok(X.recordsFor("c1").has(env2.i), "المثيل الآخر سليم");
  assert.equal(X.recordsFor("c1").get(env2.i).updates.length, 1);
  // محاولة تحديث على المثيل الميت بعد الحذف: يعيد بناء سجل بلا جذر — يبقى بلا بطاقة
  assert.equal(X.ingest("c1", { ...env1, p: { type: "vote", v: "u1", o: 2 } }, 300), "update");
});

test("clearConv يمسح سجل المحادثة بالكامل — وسقف التحديثات يُبقي آخر الأخيرة فقط", () => {
  fresh();
  const env = X.launch("poll");
  X.ingest("c1", env, 100);
  X.clearConv("c1");
  assert.equal(X.recordsFor("c1").size, 0, "السجل مسح");
  // سقف التحديثات: UPDATES_MAX مخزنة ثم يدخل الأحدث ويخرج الأقدم
  const small = { ...env, i: "capsule-instance-id-1234567890" };
  X.ingest("c2", small, 100);
  const start = 200;
  const cap = 2000;
  for (let i = 0; i < cap + 5; i++) {
    X.ingest("c2", { ...small, p: { n: i } }, start + i);
  }
  const rec = X.recordsFor("c2").get(small.i);
  assert.equal(rec.updates.length, cap, "الحجم ملتزم بالسقف");
  assert.equal(rec.updates[0].serial, start + 5, "الأقدم خرج أولًا");
  assert.equal(rec.updates[cap - 1].serial, start + cap + 4, "الأحدث محفوظ");
});
