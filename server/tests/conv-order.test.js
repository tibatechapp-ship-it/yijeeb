"use strict";
/* ============================================================
   اختبار تكاملي: ترتيب قائمة المحادثات برقم آخر رسالة لا بالطابع
   المضبّب — إزاحة ±5 أيام العشوائية كانت تقلب الترتيب عند كل تحديث.
   سيناريو: محادثة برسالة أحدث (id أكبر) بطابع مضبب قديم يجب أن تتصدر
   محادثة برسالة أقدم بطابع مضبب مستقبلي.
   ============================================================ */
const test = require("node:test");
const { validPubKey } = require("./helpers/valid-key");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const PORT = 3261; // فريد — 3260 لـ pq-rollout.test.js
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-convorder-"));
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

let tA = null, tB = null;

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "conv-order-secret-123", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
});

after(() => { try { child.kill(); } catch { /* */ } });

test("الترتيب يتبع آخر رسالة بالمعرف حتى مع طوابع مضببة معكوسة", async () => {
  const a = await api("/api/auth/register", { body: { username: "ord_alice", password: "secret123", publicKey: validPubKey() } });
  const b = await api("/api/auth/register", { body: { username: "ord_bob", password: "secret123", publicKey: validPubKey() } });
  tA = a.data.token; tB = b.data.token;

  // محادثتان: B ينشئ DM مع A أولًا (معرف رسالة أقدم لاحقًا) ثم A ينشئ DM مع B
  const convB = (await api("/api/conversations", { token: tA, body: { type: "dm", members: ["ord_bob"] } })).data.id;
  const convA = (await api("/api/conversations", { token: tB, body: { type: "dm", members: ["ord_alice"] } })).data.id;
  assert.notEqual(convB, convA);

  // رمزا التوجيه لـA في المحادثتين
  const convs = (await api("/api/conversations", { method: "GET", token: tA })).data.conversations;
  const tkB = convs.find((c) => c.id === convB).token;
  const tkA = convs.find((c) => c.id === convA).token;
  assert.ok(tkB && tkA, "رمزا التوجيه متوفران");
  const { io: Client } = require("socket.io-client");
  const sock = Client(BASE, { auth: { token: tA }, transports: ["websocket"] });
  await new Promise((res, rej) => { sock.on("connect", res); sock.on("connect_error", rej); setTimeout(() => rej(new Error("socket timeout")), 8000); });

  const now = Date.now();
  sock.emit("message", { conversationId: convB, tk: tkB, ciphertext: "QkFC", iv: "aXY=", ts: now + 4 * 86400000 });
  await new Promise((r) => setTimeout(r, 300));
  sock.emit("message", { conversationId: convA, tk: tkA, ciphertext: "TklF", iv: "aXY=", ts: now - 4 * 86400000 });
  await new Promise((r) => setTimeout(r, 300));
  sock.disconnect();

  const list = (await api("/api/conversations", { method: "GET", token: tA })).data.conversations;
  const first = list[0];
  assert.equal(first.id, convA, "محادثة A (آخر رسالة بمعرف أكبر) تتصدر رغم طابعها المضبب القديم");
  const idx = (id) => list.findIndex((c) => c.id === id);
  assert.ok(idx(convA) < idx(convB), "الترتيب حتمي بالمعرف لا بالزمن المضبب");
});
