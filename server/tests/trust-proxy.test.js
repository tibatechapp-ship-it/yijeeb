"use strict";
/* ============================================================
   P0-03 — فخ TRUST_PROXY: محلل صارم + فشل مبكر + دلالات express + عداد الترويسات
   1) وحدة: كل القيم (ناقصة/true/0..5/شاذة) والفشل الصريح في الإنتاج والتحذير في التطوير.
   2) HTTP حقيقي على تطبيق مصغر: الثقة 2 خلف قفزتين تعيد عنوان العميل؛
      الثقة 0 تُهمل X-Forwarded-For المنتحلة وتعتمد عنوان المقبس؛
      الثقة 1 تعتمد آخر قفزة؛ العداد xff_untrusted يرتفع بلا ثقة فقط.
   3) إقلاع الخادم الفعلي بقيمة شاذة في الإنتاج يفشل فورًا برسالة واضحة.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const express = require("express");
const { parseTrustProxy, applyTrustProxy } = require("../trust-proxy");
const metrics = require("../metrics");

let base = null;
let server = null;

/* ── 1) وحدة المحلل ── */
test("parseTrustProxy: القيم الناقصة والفارغة = صفر مع علم unset", () => {
  for (const v of [undefined, null, ""]) {
    const r = parseTrustProxy(v);
    assert.equal(r.hops, 0);
    assert.equal(r.unset, true);
  }
});
test("parseTrustProxy: true بمعنى 1 والأعداد 0..5 تمر كما هي", () => {
  assert.equal(parseTrustProxy("true").hops, 1);
  assert.deepEqual([0, 1, 2, 3, 4, 5].map((n) => parseTrustProxy(String(n)).hops), [0, 1, 2, 3, 4, 5]);
  assert.equal(parseTrustProxy("2").unset, undefined);
});
test("parseTrustProxy: الشاذ كله مرفوض (6 و-1 ونصوص وعشرية)", () => {
  for (const v of ["6", "-1", "abc", "2.0", "1 ", "١", "TRUE"]) {
    const r = parseTrustProxy(v);
    assert.equal(r.hops, null, `القيمة ${JSON.stringify(v)} يجب أن تُرفض`);
    assert.equal(r.invalid, v);
  }
});

/* ── 2) دلالات express عبر HTTP حقيقي ── */
function miniApp(env) {
  const app = express();
  const hops = applyTrustProxy(app, { env, logger: { warn() {} } });
  app.get("/ip", (req, res) => res.json({ ip: req.ip, hops }));
  return app;
}

function start(env) {
  return new Promise((resolve) => {
    const app = miniApp(env);
    server = app.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${server.address().port}`));
  });
}

async function getIp(xff) {
  const headers = {};
  if (xff !== undefined) headers["X-Forwarded-For"] = xff;
  const r = await fetch(base + "/ip", { headers });
  return r.json();
}

before(async () => { base = await start({ TRUST_PROXY: "2" }); });
after(() => new Promise((r) => (server ? server.close(r) : r())));

test("TRUST_PROXY=2 خلف قفزتين يعيد عنوان العميل الأصلي (قبل آخر وسيطين)", async () => {
  const j = await getIp("203.0.113.7, 10.0.0.2");
  assert.equal(j.hops, 2);
  assert.equal(j.ip, "203.0.113.7");
});
test("TRUST_PROXY=1 يعتمد آخر قفزة فقط", async () => {
  await server.close();
  base = await start({ TRUST_PROXY: "1" });
  const j = await getIp("203.0.113.7, 10.0.0.2");
  assert.equal(j.hops, 1);
  assert.equal(j.ip, "10.0.0.2");
});
test("الثقة صفر: ترويسة XFF مزورة لا تُعتمد — يُعتمد عنوان المقبس، والعداد يرتفع", async () => {
  await server.close();
  const beforeCount = metrics.counters.xff_untrusted || 0;
  base = await start({ TRUST_PROXY: undefined });
  const j = await getIp("198.51.100.9");
  assert.equal(j.hops, 0);
  assert.equal(j.ip, "127.0.0.1"); // عنوان المقبس لا رأس المنتحل
  assert.ok(metrics.counters.xff_untrusted >= beforeCount + 1, "عداد xff_untrusted يجب أن يرتفع");
});
test("الثقة صفر بلا ترويسات XFF: العداد لا يتحرك", async () => {
  const beforeCount = metrics.counters.xff_untrusted || 0;
  await getIp(undefined);
  assert.equal(metrics.counters.xff_untrusted || 0, beforeCount);
});
test("قيمة شاذة في الإنتاج ترمي فورًا (فشل إقلاع)", () => {
  const app = express();
  assert.throws(() => applyTrustProxy(app, { env: { NODE_ENV: "production", TRUST_PROXY: "banana" } }), /TRUST_PROXY/);
});
test("قيمة شاذة في التطوير: تحذير وعوملة بصفر", () => {
  const warns = [];
  const app = express();
  const hops = applyTrustProxy(app, { env: { TRUST_PROXY: "banana" }, logger: { warn: (m) => warns.push(m) } });
  assert.equal(hops, 0);
  assert.ok(warns.some((w) => w.includes("banana")));
});
test("بلا ضبط في الإنتاج: تحذير واحد صريح", () => {
  const warns = [];
  const app = express();
  applyTrustProxy(app, { env: { NODE_ENV: "production" }, logger: { warn: (m) => warns.push(m) } });
  assert.ok(warns.some((w) => w.includes("TRUST_PROXY غير مضبوط في الإنتاج")));
});

/* ── 3) إقلاع الخادم الفعلي بقيمة شاذة يفشل فورًا ── */
test("server.js في الإنتاج بـTRUST_PROXY=banana يموت مبكرًا برسالة واضحة", async () => {
  const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-tp-test-"));
  await new Promise((resolve) => {
    const child = spawn(process.execPath, [path.join(__dirname, "..", "server.js")], {
      cwd: path.join(__dirname, ".."),
      env: { ...process.env, PORT: "0", NODE_ENV: "production", TRUST_PROXY: "banana", JWT_SECRET: "tp-test-secret", DATA_DIR: TMP },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let err = "";
    child.stderr.on("data", (d) => { err += d; });
    const timer = setTimeout(() => { child.kill("SIGKILL"); resolve(new Error("لم يمت خلال 10 ثوانٍ")); }, 10000);
    child.on("exit", (code) => {
      clearTimeout(timer);
      resolve((code !== 0 && err.includes("TRUST_PROXY")) ? null : new Error(`code=${code} stderr=${err.slice(0, 300)}`));
    });
  }).then((err) => { assert.ifError(err); });
});
