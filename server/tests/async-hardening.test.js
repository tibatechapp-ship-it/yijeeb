"use strict";
/* ============================================================
   hardening-r2 م3: اختبارات غلاف المعالجات غير المتزامنة (aw)

   الخلفية المُثبتة بالمراجعة الشاملة: Express 4 لا يلتقط رفض الوعد
   داخل معالج async — كان الرفض يعلّق الطلب بلا استجابة إلى الأبد
   (يلتقطه unhandledRejection في server.js بسجل فقط). كانت أربعة
   عشر معالجًا مكشوفًا قبل هذا الإصلاح: /api/attachments و/api/account
   وسبعة في auth.js ومسار جوجل.

   ثلاث طبقات هنا:
   1) وحدوية: aw يحوّل الرفض إلى next(err) ويحفظ err.status.
   2) تكاملية: خادم Express حقيقي — مسار يرفض يعيد استجابة فورية
      بالحالة الصحيحة (لا تعليق)، ومسار متزامن يرمي يصل للخطأ أيضًا.
   3) بنيوية حارسة: كل معالج `async (req` في الخادم الثلاثي
      (server.js/auth.js/google.js) مغلّف بـaw( — أي معالج async
      جديد بلا غلاف يفشل في CI قبل المراجعة.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");
const express = require("express");
const aw = require("../aw.js");
const security = require("../security.js");

/* ---------- 1) الوحدوية: aw يحوّل الرفض إلى next ---------- */
test("aw: الرفض يذهب إلى next مع حفظ err.status", async () => {
  let captured = null;
  const handler = aw(async () => {
    throw Object.assign(new Error("disk full"), { status: 507 });
  });
  const res = { status: () => ({ json: () => {} }) };
  handler({ url: "/x" }, res, (e) => { captured = e; });
  await new Promise((r) => setImmediate(r));
  assert.ok(captured, "next يجب أن يُستدعى بالخطأ");
  assert.equal(captured.message, "disk full");
  assert.equal(captured.status, 507);
});

test("aw: نجاح المعالج لا يلمس next إطلاقًا", async () => {
  let nextCalled = 0;
  let wrote = null;
  const handler = aw(async (req, res) => { res.json({ ok: true }); });
  const res = { json: (v) => { wrote = v; } };
  handler({}, res, () => { nextCalled++; });
  await new Promise((r) => setImmediate(r));
  assert.equal(nextCalled, 0);
  assert.deepEqual(wrote, { ok: true });
});

/* ---------- 2) التكاملية: Express حقيقي على منفذ عابر ---------- */
function requestOnce(port, method, reqPath, body) {
  return new Promise((resolve, reject) => {
    const data = body ? JSON.stringify(body) : null;
    const req = http.request(
      { host: "127.0.0.1", port, method, path: reqPath, headers: data ? { "content-type": "application/json", "content-length": Buffer.byteLength(data) } : {} },
      (res) => {
        let raw = "";
        res.on("data", (c) => { raw += c; });
        res.on("end", () => resolve({ status: res.statusCode, body: raw }));
      }
    );
    req.on("error", reject);
    req.setTimeout(3000, () => { req.destroy(new Error("timeout — الطلب تعلق!")); });
    if (data) req.write(data);
    req.end();
  });
}

test("تكامل: معالج async رافض مغلّف بـaw يعيد استجابة فورية لا تعليق", async () => {
  const app = express();
  app.post("/boom", aw(async () => {
    throw Object.assign(new Error("upload write failed"), { status: 507 });
  }));
  app.use(security.errorHandler);
  const server = app.listen(0);
  try {
    const r = await requestOnce(server.address().port, "POST", "/boom", {});
    assert.notEqual(r.status, undefined, "استجابة وصلت — الطلب لم يعلق");
    assert.equal(r.status, 507, "err.status حفظ عبر errorHandler");
    assert.match(r.body, /upload write failed/);
  } finally {
    server.close();
  }
});

test("تكامل: استثناء متزامن في معالج غير مغلف يصل errorHandler أيضًا (Express يلتقط المتزامن)", async () => {
  const app = express();
  app.get("/sync-throw", () => { throw new Error("sync crash"); });
  app.use(security.errorHandler);
  const server = app.listen(0);
  try {
    const r = await requestOnce(server.address().port, "GET", "/sync-throw");
    assert.equal(r.status, 500);
  } finally {
    server.close();
  }
});

/* ---------- 3) الحارس البنيوي: كل async مغلف بـaw ---------- */
const SERVER_FILES = ["server.js", "auth.js", "google.js"];
const MIN_ASYNC_HANDLERS = 10; // الواقع الحالي: 2 في server.js + 7 في auth.js + 1 في google.js

test("حارس بنيوي: كل معالج async في الخادم مغلّف بـaw( — بلا استثناء", () => {
  let total = 0;
  for (const name of SERVER_FILES) {
    const src = fs.readFileSync(path.join(__dirname, "..", name), "utf8");
    const lines = src.split("\n");
    lines.forEach((line, i) => {
      if (/async \(req/.test(line)) {
        total++;
        assert.ok(
          /aw\(/.test(line),
          `${name}:${i + 1} معالج async بلا غلاف aw — الرفض سيعلق الطلب بلا استجابة. غلّفه بـaw(async (req, res) => { ... }) وأغلق بـ}));`
        );
      }
    });
  }
  assert.ok(
    total >= MIN_ASYNC_HANDLERS,
    `عدد المعالجات async انخفض عن الواقع المثبت (${total} < ${MIN_ASYNC_HANDLERS}) — راجع التغيير أو حدّث الحد الأدنى بعد تحقق مقصود`
  );
});

test("حارس بنيوي: aw.js موجود ومطلوب في الملفات الثلاثة", () => {
  assert.ok(fs.existsSync(path.join(__dirname, "..", "aw.js")), "server/aw.js مفقود");
  for (const name of SERVER_FILES) {
    const src = fs.readFileSync(path.join(__dirname, "..", name), "utf8");
    assert.ok(src.includes('require("./aw")'), `${name} لا يستورد aw`);
  }
});
