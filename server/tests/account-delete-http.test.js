"use strict";
/* ============================================================
   PDPL — DELETE /api/account على HTTP الحقيقي (خادم مُقلَع فعليًا):
   1) بلا توكن: 401. بتوكن وبلا كلمة مرور: 400. بكلمة خاطئة: 403.
   2) بكلمة صحيحة: 204 — ثم التوكن نفسه يموت فورًا (401) وإعادة الدخول
      بالهوية القديمة مستحيلة (الصف محيّر).
   3) الطرف الآخر (الشاهد) سليم: توكنه حي ومساراته تعمل بعد حذف غيره.
   يكمّل account-delete.test.js (منطق العبارات على القاعدة مباشرة).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { validPubKey } = require("./helpers/valid-key");

const PORT = 3266;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-accdel-http-test-"));
const SERVER = path.join(__dirname, "..", "server.js");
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

let victimToken = "", keeperToken = "";

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "accdel-http-test-secret", AGENTS_ENABLED: "0" },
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

test("التسجيل: الضحية والشاهد", async () => {
  const v = await api("/api/auth/register", { body: { username: "delme_user", password: "delete-me-1", publicKey: validPubKey(), locale: "ar" } });
  assert.equal(v.status, 200, "تسجيل الضحية");
  victimToken = v.data.token;
  const k = await api("/api/auth/register", { body: { username: "keeper_user", password: "keep-me-1", publicKey: validPubKey(), locale: "ar" } });
  assert.equal(k.status, 200, "تسجيل الشاهد");
  keeperToken = k.data.token;
});

test("بلا توكن: 401", async () => {
  const r = await api("/api/account", { method: "DELETE", body: { password: "x" } });
  assert.equal(r.status, 401);
});

test("بتوكن وبلا كلمة مرور: 400 — وبكلمة خاطئة: 403", async () => {
  const noPass = await api("/api/account", { method: "DELETE", token: victimToken, body: {} });
  assert.equal(noPass.status, 400);
  const bad = await api("/api/account", { method: "DELETE", token: victimToken, body: { password: "totally-wrong" } });
  assert.equal(bad.status, 403);
});

test("الحذف الصحيح: 204 — والتوكن القديم يموت فورًا (401)", async () => {
  const del = await api("/api/account", { method: "DELETE", token: victimToken, body: { password: "delete-me-1" } });
  assert.equal(del.status, 204);
  // التوكن الصادر قبل الحذف ميت — token_version قفز والجلسات مُحيت
  const after = await api("/api/auth/sessions", { method: "GET", token: victimToken });
  assert.equal(after.status, 401, "توكن ما قبل الحذف ميت");
});

test("إعادة الدخول بالهوية القديمة مستحيلة — الصف محيّر", async () => {
  const relogin = await api("/api/auth/login", { body: { username: "delme_user", password: "delete-me-1" } });
  assert.equal(relogin.status, 401, "الحساب بلا هُويّة قابلة للدخول");
});

test("الشاهد سليم: توكنه حي ومساره يعمل بعد حذف غيره", async () => {
  const s = await api("/api/auth/sessions", { method: "GET", token: keeperToken });
  assert.equal(s.status, 200, "الشاهد غير متأثر");
  assert.ok(Array.isArray(s.data.sessions) && s.data.sessions.length >= 1);
});
