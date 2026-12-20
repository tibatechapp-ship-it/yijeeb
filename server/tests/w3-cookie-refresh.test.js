"use strict";
/* ============================================================
   W3 (مراجعة Gemini 2026-12-21): كوكي الجلسة HttpOnly (FE-002/P1-5)
   على HTTP حقيقي — العقد الأمني للجلسة الحقيقية:
   1) التسجيل يضبط الكوكي بخصائصه الصارمة (HttpOnly/SameSite=Strict/path=/api/auth).
   2) /refresh بالكوكي وحده يعمل (بلا رمز جسم) ويدوّر ويُحدّث الكوكي.
   3) الجلسة المخادعة (رأس X-Yijeeb-Scope: decoy) لا تضبط كوكي إطلاقًا
      — لا تصادم بين الجلستين على نفس الأصل — وتجديد الجسم يعمل لها.
   4) /logout الجديد: يُبطل الجلسة الخادمية فعليًا (me => 401) ويمسح الكوكي.
   5) العميل القديم (رمز الجسم) يظل مقبولًا — توافق ترحيلي.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { validPubKey } = require("./helpers/valid-key");

const PORT = 3271;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-cookie-test-"));
const SERVER = path.join(__dirname, "..", "server.js");
let child = null;
let logs = "";

function wait(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function waitHealth() {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + "/health"); if (r.ok) return; } catch { /* لم يبدأ بعد */ }
    await wait(100);
  }
  throw new Error("server did not start\n" + logs);
}

function extractSetCookies(res) {
  return (res.headers.getSetCookie ? res.headers.getSetCookie() : [res.headers.get("set-cookie")].filter(Boolean))
    .map((c) => c.split(";")[0].split("="));
}

async function registerUser(username, scope = null) {
  const headers = { "Content-Type": "application/json" };
  if (scope) headers["x-yijeeb-scope"] = scope;
  const res = await fetch(BASE + "/api/auth/register", {
    method: "POST", headers,
    body: JSON.stringify({ username, password: "cookie-pass-123", publicKey: validPubKey(), locale: "ar" }),
  });
  assert.equal(res.status, 200, "تسجيل " + username);
  // تُلتقط ترويسات Set-Cookie قبل استهلاك الجسم
  const setCookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
  return { data: await res.json(), res, setCookies };
}

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "cookie-test-secret", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
});

after(async () => {
  if (child) { try { child.kill("SIGTERM"); } catch { /* */ } }
  await wait(200);
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("التسجيل يضبط كوكي الجلسة بخصائصه الصارمة", async () => {
  const { res } = await registerUser("ck_user1");
  const pairs = extractSetCookies(res);
  const ck = pairs.find((p) => p[0] === "yijeeb_r");
  assert.ok(ck, "كوكي yijeeb_r مضبوط");
  assert.ok(ck[1] && ck[1].length >= 20, "قيمة رمز تحديث صالحة");
  const raw = res.headers.getSetCookie().find((c) => c.startsWith("yijeeb_r="));
  assert.match(raw, /HttpOnly/i, "HttpOnly");
  assert.match(raw, /SameSite=Strict/i, "SameSite=Strict");
  assert.match(raw, /Path=\/api\/auth/i, "Path=/api/auth");
});

test("/refresh بالكوكي وحده يعمل ويدوّر الكوكي", async () => {
  const { res } = await registerUser("ck_user2");
  const ck = extractSetCookies(res).find((p) => p[0] === "yijeeb_r");
  const oldVal = ck[1];
  // تجديد بجسم فارغ + الكوكي فقط
  const r = await fetch(BASE + "/api/auth/refresh", {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: "yijeeb_r=" + oldVal },
    body: "{}",
  });
  assert.equal(r.status, 200, "الكوكي وحده يكفي");
  const data = await r.json();
  assert.ok(data.token && data.refresh, "زوج جديد يعود (توافق العملاء)");
  const newCk = extractSetCookies(r).find((p) => p[0] === "yijeeb_r");
  assert.ok(newCk && newCk[1] !== oldVal, "الكوكي دوّر");
  // الكوكي الجديد يعمل بدوره
  const r2 = await fetch(BASE + "/api/auth/refresh", {
    method: "POST", headers: { "Content-Type": "application/json", Cookie: "yijeeb_r=" + newCk[1] }, body: "{}",
  });
  assert.equal(r2.status, 200, "الكوكي الجديد صالح");
});

test("الجلسة المخادعة لا تضبط كوكي وتجديدها بالجسم يعمل", async () => {
  const { data, setCookies } = await registerUser("ck_decoy", "decoy");
  assert.ok(!setCookies.some((c) => c.startsWith("yijeeb_r=")), "بلا كوكي للنطاق المخادع");
  const r = await fetch(BASE + "/api/auth/refresh", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh: data.refresh }),
  });
  assert.equal(r.status, 200, "تجديد الجسم يعمل للمخادع");
});

test("العميل القديم: رمز الجسم يظل مقبولًا (ترحيل رحيم)", async () => {
  const { data } = await registerUser("ck_legacy");
  const r = await fetch(BASE + "/api/auth/refresh", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh: data.refresh }),
  });
  assert.equal(r.status, 200, "الجسم يظل أولوية");
});

test("/logout يُبطل الجلسة خادميًا ويمسح الكوكي", async () => {
  const { data, res } = await registerUser("ck_logout");
  const ck = extractSetCookies(res).find((p) => p[0] === "yijeeb_r");
  const auth = { Authorization: "Bearer " + data.token };
  // الجلسة حية
  const me1 = await fetch(BASE + "/api/auth/me", { headers: auth });
  assert.equal(me1.status, 200);
  // خروج
  const lo = await fetch(BASE + "/api/auth/logout", { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: "{}" });
  assert.equal(lo.status, 200);
  const loCookies = extractSetCookies(lo);
  const cleared = loCookies.find((p) => p[0] === "yijeeb_r");
  assert.ok(cleared && cleared[1] === "", "الكوكي مُسح");
  // الجلسة ماتت خادميًا (لم تكن تموت قبل W3!)
  const me2 = await fetch(BASE + "/api/auth/me", { headers: auth });
  assert.equal(me2.status, 401, "الجلسة الخادمية أُبطلت");
  // كوكي الجلسة الميتة لن يجدد بعد الآن
  const r = await fetch(BASE + "/api/auth/refresh", {
    method: "POST", headers: { "Content-Type": "application/json", Cookie: "yijeeb_r=" + ck[1] }, body: "{}",
  });
  assert.equal(r.status, 401, "عائلة التحديث ماتت مع الخروج");
});
