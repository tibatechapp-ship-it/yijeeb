"use strict";
/* ============================================================
   اختبار F5-ت9 (تكامل حقيقي): مزامنة حالة القراءة بين أجهزة المالك —
   جهازان متصلان لنفس الحساب؛ قراءة أحد تصل لبقية أجهزته (read:sync)،
   ورسالة خارج الحد الأعلى للخادم لا تُزامَن.
   ============================================================ */
const test = require("node:test");
const { validPubKey } = require("./helpers/valid-key");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { io } = require("socket.io-client");

const PORT = 3252;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-readsync-test-"));
const SERVER = path.join(__dirname, "..", "server.js");
let child = null;
let logs = "";

function wait(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function waitHealth() {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + "/health"); if (r.ok) return; } catch { /* */ }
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

function connectSocket(token) {
  const s = io(BASE, { auth: { token }, transports: ["websocket"], reconnection: false });
  return new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error("socket connect timeout")), 10000);
    s.on("connect", () => { clearTimeout(t); res(s); });
    s.on("connect_error", (e) => { clearTimeout(t); rej(e); });
  });
}

let t1 = "", t2 = "";

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "readsync-secret-123", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
  const reg = await api("/api/auth/register", {
    body: { username: "rs_alice", password: "secret123", publicKey: validPubKey(), locale: "ar" },
  });
  assert.equal(reg.status, 200);
  t1 = reg.data.token;
  const lg = await api("/api/auth/login", { body: { username: "rs_alice", password: "secret123" } });
  assert.equal(lg.status, 200);
  t2 = lg.data.token;
});

after(async () => {
  if (child) { try { child.kill("SIGTERM"); } catch { /* */ } await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("قراءة جهاز تُزامن بقية أجهزة المالك نفسه (read:sync)", async () => {
  const conv = await api("/api/conversations", {
    token: t1, body: { type: "group", name: "rs-test", members: [] },
  });
  assert.equal(conv.status, 200);
  const convId = conv.data.id;

  const s1 = await connectSocket(t1); // الجهاز الذي يقرأ
  const s2 = await connectSocket(t2); // جهاز آخر لنفس الحساب
  try {
    // رسالة واحدة حتى يقبل الخادم معرّف القراءة (≤ آخر معرّف)
    const gotMsg = new Promise((res) => s1.once("message", res));
    s1.emit("message", { conversationId: convId, ciphertext: Buffer.from("hello").toString("base64"), iv: Buffer.from("0".repeat(16)).toString("base64"), type: "text" });
    await gotMsg;
    await wait(300);

    const gotSync = new Promise((res) => s2.once("read:sync", res));
    s1.emit("read", { conversationId: convId, messageId: 1 });
    const sync = await Promise.race([
      gotSync,
      wait(4000).then(() => null),
    ]);
    assert.ok(sync, "read:sync وصل للجهاز الثاني");
    assert.equal(sync.conversationId, convId);
    assert.equal(sync.messageId, 1);
  } finally {
    s1.disconnect(); s2.disconnect();
    await wait(200);
  }
});

test("معرّف قراءة فوق آخر رسالة → لا read:sync (حرس الخادم)", async () => {
  const s1 = await connectSocket(t1);
  const s2 = await connectSocket(t2);
  try {
    let hit = false;
    s2.on("read:sync", () => { hit = true; });
    s1.emit("read", { conversationId: 1, messageId: 999999 });
    await wait(1200);
    assert.equal(hit, false, "بلا مزامنة لمعرّف غير صالح");
  } finally {
    s1.disconnect(); s2.disconnect();
    await wait(200);
  }
});
