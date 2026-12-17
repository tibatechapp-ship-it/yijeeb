"use strict";
/* ============================================================
   YJ-11 (ADR-008) — توكن وصول قصير + رمز تحديث دوّار، على HTTP حقيقي:
   1) كل مواقع الدخول تُعيد زوجًا (token ≈ 15د + refresh) والوصول يعمل.
   2) الدوران: كل تحديث يدوّر الرمز (القديم يُعلّم used_at) والجديد بنفس
      العائلة والمهلة المطلقة، والزوج الجديد يعمل فورًا.
   3) سماحية السباق: إعادة استخدام فورية (تبويبان يشاركان التخزين) تنجح
      بلا تدمير متبادل — ثم ما بعد السماحية = كشف إساءة: العائلة كلها
      وجلستها تموت حتى الرمز الجديد الصادر قبلها.
   4) انتهاء توكن الوصول يعود بـcode: token_expired (عقد التجديد الصامت)،
      والرموز طويلة العمر القديمة (ما قبل الجولة) تبقى مقبولة — ترحيل رحيم.
   5) الإبطال يتبع الإبطال: تغيير كلمة المرور، إبطال الجلسة المفردة، فصل
      الجهاز، وحذف الحساب — كلها تقتل عائلة التحديث.
   6) الرمز المجهول/المشوه يُرفض. السباق المتوازي (وعدان بنفس الرمز)
      ينجح كلاهما بلا تدمير.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const jwt = require("jsonwebtoken");
const { validPubKey } = require("./helpers/valid-key");

const PORT = 3267;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-refresh-test-"));
const SERVER = path.join(__dirname, "..", "server.js");
const SECRET = "refresh-test-secret";
const GRACE_MS = 500;
let child = null;
let logs = "";

function wait(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function waitHealth() {
  for (let i = 0; i < 80; i++) {
    try {
      const r = await fetch(BASE + "/health");
      if (r.ok) return;
    } catch { /* لم يبدأ بعد */ }
    await wait(100);
  }
  throw new Error("server did not start\n" + logs);
}

async function api(p, { method = "POST", token = null, body = null } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const r = await fetch(BASE + p, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const data = await r.json().catch(() => ({}));
  return { status: r.status, data };
}

async function registerUser(username, password, device = undefined) {
  const body = { username, password, publicKey: validPubKey(), locale: "ar" };
  if (device) body.device = device;
  const r = await api("/api/auth/register", { body });
  assert.equal(r.status, 200, `تسجيل ${username}`);
  return r.data; // { token, refresh, user }
}

let seq = 0;
function uname() { return "rf_yj11_" + (++seq) + "_" + Math.random().toString(36).slice(2, 8); }

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: {
      ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: SECRET,
      AGENTS_ENABLED: "0", REFRESH_GRACE_MS: String(GRACE_MS),
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
});

after(async () => {
  if (child) { try { child.kill("SIGTERM"); } catch { /* */ } await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("التسجيل يُعيد زوجًا: توكن وصول ≈15 دقيقة + رمز تحديث — والوصول يعمل", async () => {
  const { token, refresh, user } = await registerUser(uname(), "pass-yj11-1");
  assert.ok(token, "توكن وصول موجود");
  assert.ok(refresh && refresh.length >= 40, "رمز تحديث 256 بت base64url");
  assert.ok(user && user.id, "المستخدم موجود");
  // عمر توكن الوصول من حقل exp − iat ≈ 900ث
  const payload = jwt.decode(token);
  assert.equal(payload.exp - payload.iat, 900, "TTL توكن الوصول = 15 دقيقة");
  const me = await api("/api/auth/me", { method: "GET", token });
  assert.equal(me.status, 200, "الوصول يعمل");
});

test("الدخول بكلمة المرور يُعيد زوجًا بنفس الشكل", async () => {
  const u = uname(), p = "pass-yj11-2";
  await registerUser(u, p);
  const r = await api("/api/auth/login", { body: { username: u, password: p } });
  assert.equal(r.status, 200);
  assert.ok(r.data.token && r.data.refresh, "الزوج كامل عند الدخول");
});

test("الدوران: تحديث ناجح يدوّر الرمز — والزوج الجديد يعمل فورًا", async () => {
  const u = uname();
  const d1 = await registerUser(u, "pass-yj11-3");
  const r1 = await api("/api/auth/refresh", { body: { refresh: d1.refresh } });
  assert.equal(r1.status, 200, "التحديث نجح");
  assert.ok(r1.data.token && r1.data.refresh, "الزوج الجديد كامل");
  assert.notEqual(r1.data.refresh, d1.refresh, "رمز التحديث دوّار — لا يُعاد نفسه");
  const me = await api("/api/auth/me", { method: "GET", token: r1.data.token });
  assert.equal(me.status, 200, "توكن الوصول الجديد يعمل");
});

test("سماحية السباق: إعادة استخدام فورية للرمز المدوّر تنجح (تبويبان) — ثم ما بعد السماحية يكشف الإساءة ويدمر العائلة كلها", async () => {
  const u = uname();
  const d1 = await registerUser(u, "pass-yj11-4");
  // الدوران الأول
  const r1 = await api("/api/auth/refresh", { body: { refresh: d1.refresh } });
  assert.equal(r1.status, 200);
  // إعادة استخدام فورية (خلال السماحية): تبويب متأخر — تنجح
  const r2 = await api("/api/auth/refresh", { body: { refresh: d1.refresh } });
  assert.equal(r2.status, 200, "السباق داخل السماحية لا يدمّر تبويبين متبادلين");
  assert.ok(r2.data.refresh && r2.data.refresh !== d1.refresh);
  // ما بعد السماحية: إعادة الاستخدام = إساءة
  await wait(GRACE_MS + 150);
  const r3 = await api("/api/auth/refresh", { body: { refresh: d1.refresh } });
  assert.equal(r3.status, 401, "إعادة الاستخدام بعد السماحية مرفوضة");
  // العائلة كلها ميتة — حتى الرموز الصادرة قبل الكشف
  const heir = await api("/api/auth/refresh", { body: { refresh: r2.data.refresh } });
  assert.equal(heir.status, 401, "العائلة المُبطلة تموت بكامل رموزها");
  // والجلسة نفسها مُبطلة: رمز الوصول الصادر قبل الكشف ميت أيضًا
  const me = await api("/api/auth/me", { method: "GET", token: r1.data.token });
  assert.equal(me.status, 401, "جلسة كشف الإساءة تُبطل رمز الوصول المرتبط بها");
});

test("انتهاء توكن الوصول يعود بـcode: token_expired — وبقايا الجلسة صالحة", async () => {
  const u = uname();
  const d1 = await registerUser(u, "pass-yj11-5");
  // جلسة الجلسة الحية: من قائمة الجلسات
  const sess = await api("/api/auth/sessions", { method: "GET", token: d1.token });
  const jti = sess.data.sessions[0].id;
  const payload = jwt.decode(d1.token);
  // توكن منتهٍ يدويًا: نفس الحمولة وexp في الماضي — موقّع بالسر نفسه
  const expired = jwt.sign(
    { sub: payload.sub, username: payload.username, tv: payload.tv, jti, exp: Math.floor(Date.now() / 1000) - 60, iat: Math.floor(Date.now() / 1000) - 120 },
    SECRET, { algorithm: "HS256" }
  );
  const r = await api("/api/auth/me", { method: "GET", token: expired });
  assert.equal(r.status, 401);
  assert.equal(r.data.error, "unauthorized");
  assert.equal(r.data.code, "token_expired", "عقد التجديد الصامت: code يميز الانتهاء من الرفض");
  // رمز مزيّف (توقيع خاطئ) يبقى رفضًا صريحًا بلا code — لا تجديد زائف
  const forged = jwt.sign(
    { sub: payload.sub, username: payload.username, tv: payload.tv, jti },
    "wrong-secret", { algorithm: "HS256", expiresIn: "15m" }
  );
  const f = await api("/api/auth/me", { method: "GET", token: forged });
  assert.equal(f.status, 401);
  assert.equal(f.data.code, undefined, "التزييف لا يُميّز كـtoken_expired");
});

test("الرموز طويلة العمر القديمة (ما قبل الجولة) تبقى مقبولة — ترحيل رحيم", async () => {
  const u = uname();
  const d1 = await registerUser(u, "pass-yj11-6");
  const sess = await api("/api/auth/sessions", { method: "GET", token: d1.token });
  const jti = sess.data.sessions[0].id;
  const payload = jwt.decode(d1.token);
  const legacy = jwt.sign(
    { sub: payload.sub, username: payload.username, tv: payload.tv, jti },
    SECRET, { algorithm: "HS256", expiresIn: "30d" }
  );
  const me = await api("/api/auth/me", { method: "GET", token: legacy });
  assert.equal(me.status, 200, "توكن قديم بعمر 30 يومًا يعمل حتى ينتهي طبيعيًا");
});

test("الرمز المجهول/المشوه يُرفض بلا تسريب", async () => {
  const bad1 = await api("/api/auth/refresh", { body: { refresh: "" } });
  assert.equal(bad1.status, 401);
  const bad2 = await api("/api/auth/refresh", { body: { refresh: "short" } });
  assert.equal(bad2.status, 401);
  const bad3 = await api("/api/auth/refresh", { body: { refresh: "x".repeat(64) } });
  assert.equal(bad3.status, 401, "رمز عشوائي غير معروف مرفوض");
  const bad4 = await api("/api/auth/refresh", { body: {} });
  assert.equal(bad4.status, 401);
});

test("تغيير كلمة المرور يقتل عائلة التحديث", async () => {
  const u = uname();
  const d1 = await registerUser(u, "pass-yj11-7");
  const ch = await api("/api/auth/change-password", {
    token: d1.token,
    body: { oldPassword: "pass-yj11-7", newPassword: "pass-yj11-7b" },
  });
  assert.equal(ch.status, 200);
  const r = await api("/api/auth/refresh", { body: { refresh: d1.refresh } });
  assert.equal(r.status, 401, "عائلة ما قبل التغيير ميتة");
});

test("إبطال الجلسة المفردة يقتل عائلتها", async () => {
  const u = uname();
  const d1 = await registerUser(u, "pass-yj11-8");
  const sess = await api("/api/auth/sessions", { method: "GET", token: d1.token });
  const sid = sess.data.sessions[0].id;
  const del = await api(`/api/auth/sessions/${sid}`, { method: "DELETE", token: d1.token });
  assert.equal(del.status, 200);
  const r = await api("/api/auth/refresh", { body: { refresh: d1.refresh } });
  assert.equal(r.status, 401, "عائلة الجلسة المُبطلة تموت معها");
});

test("فصل الجهاز يقتل عائلاته", async () => {
  const u = uname();
  const dev = { id: "dev-" + Math.random().toString(36).slice(2, 14), name: "yj11-device", platform: "test" };
  const d1 = await registerUser(u, "pass-yj11-9", dev);
  assert.ok(d1.refresh);
  const del = await api(`/api/auth/devices/${dev.id}`, { method: "DELETE", token: d1.token });
  assert.equal(del.status, 200);
  const r = await api("/api/auth/refresh", { body: { refresh: d1.refresh } });
  assert.equal(r.status, 401, "عائلة الجهاز الفصل تموت معه");
});

test("حذف الحساب يقتل عائلة التحديث داخل معاملة المحو نفسها", async () => {
  const u = uname(), p = "pass-yj11-a";
  const d1 = await registerUser(u, p);
  const del = await api("/api/account", { method: "DELETE", token: d1.token, body: { password: p } });
  assert.equal(del.status, 204);
  const r = await api("/api/auth/refresh", { body: { refresh: d1.refresh } });
  assert.equal(r.status, 401, "رمز تحديث حساب محوٍ ميت");
});

test("السباق المتوازي: وعدان بنفس الرمز في نفس اللحظة — كلاهما ينجح بلا تدمير متبادل", async () => {
  const u = uname();
  const d1 = await registerUser(u, "pass-yj11-b");
  const [a, b] = await Promise.all([
    api("/api/auth/refresh", { body: { refresh: d1.refresh } }),
    api("/api/auth/refresh", { body: { refresh: d1.refresh } }),
  ]);
  assert.equal(a.status, 200, "الفائز بالحجز الذري يدور");
  assert.equal(b.status, 200, "الخاسر يدخل سماحية السباق ويكمل");
  // الزوجان الصادران حيان — كلا رمز التحديث يعمل لاحقًا (عائلة حية)
  const ra = await api("/api/auth/refresh", { body: { refresh: a.data.refresh } });
  assert.equal(ra.status, 200, "رمز الفائز حي");
  const rb = await api("/api/auth/refresh", { body: { refresh: b.data.refresh } });
  assert.equal(rb.status, 200, "رمز الخاسر حي أيضًا — العائلة واحدة");
});

test("رمز تحديث بعد رفع الإصدار (تغيير هوية E2EE) مرفوض — الختم المرسل يشتغل", async () => {
  const u = uname();
  const d1 = await registerUser(u, "pass-yj11-c");
  // تبديل الهوية يتطلب كلمة المرور ويرفع token_version
  const up = await api("/api/auth/update-public-key", {
    token: d1.token,
    body: { publicKey: validPubKey(), oldPassword: "pass-yj11-c" },
  });
  assert.equal(up.status, 200);
  const r = await api("/api/auth/refresh", { body: { refresh: d1.refresh } });
  assert.equal(r.status, 401, "الإصدار المختوم في الصف يكشف القفزة حتى بلا حذف صريح");
});
