"use strict";
/* ============================================================
   اختبار F7-ت22 (تكامل حقيقي): تطبيقات WebXDC تعبر مسار الرسائل —
   خادم حقيقي + مستخدمان بsocket.io-client في مجموعة؛ غلاف تطبيق
   (جذري ثم تحديث) يُرسل مشفرًا ويُتحقق:
   1) السلك الخارجي بلا أي ميتاداتا تطبيق — المفاتيح مجموعة موثقة
      بالضبط (zero metadata: لا نوع، لا مرسل، لا معرف مثيل خارج المعتم).
   2) الحمولة تصل سليمة للطرفين (صدى المرسل mine + الطرف).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { io } = require("socket.io-client");
const C = require("../../app/crypto.js");

const PORT = 3223;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-webxdc-test-"));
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

// انتظار حدث message مع جمعه (قد يصل أكثر من نسخة)
function collectMessages(socket, ms) {
  const got = [];
  const onMsg = (m) => got.push(m);
  socket.on("message", onMsg);
  return { promise: wait(ms).then(() => { socket.off("message", onMsg); return got; }), got };
}

// مفتاح AES مشترك خارج النطاق — التركيز هنا على النقل لا على إدارة مفاتيح المجموعة
let sharedKey = null;

async function sealAppEnv(env) {
  const padded = C.padToBucket(JSON.stringify(env), C.PADDING_BUCKETS, 0).container;
  return C.encrypt(sharedKey, padded, null);
}

// مفاتيح السلك الموثقة — أي مفتاح خارج هذه المجموعة يعني تسريب ميتاداتا
// درس المراجعة 2026-12-16 (انتحال المرسل): senderId انضم للمعتم — هوية مُصادَقة من
// جلسة الخادم ليرفض المستقبل env.f المخالف؛ بقية الميتاداتا (معرف المحادثة/النوع/الاسم) معتمة كما كانت
const WIRE_KEYS = new Set(["tk", "ciphertext", "iv", "id", "time", "senderId", "ephemeral_ttl", "key_version", "attachmentId", "mine"]);

let tA = "", tB = "";

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "webxdc-secret-123", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
  sharedKey = await C.importAesKey(C.b64(crypto.getRandomValues(new Uint8Array(32))));
  for (const [u, suffix] of [["wx_alice", "a"], ["wx_bob", "b"]]) {
    const kp = await C.genKeypair();
    const reg = await api("/api/auth/register", {
      body: { username: u, password: "secret123", publicKey: kp.publicKey, locale: "ar" },
    });
    assert.equal(reg.status, 200);
    if (suffix === "a") tA = reg.data.token; else tB = reg.data.token;
  }
  const lg = await api("/api/auth/login", { body: { username: "wx_bob", password: "secret123" } });
  assert.equal(lg.status, 200);
  tB = lg.data.token;
});

after(async () => {
  if (child) { try { child.kill("SIGTERM"); } catch { /* */ } await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("غلاف تطبيق (جذري + تحديث) يعبر البث بلا أي ميتاداتا خارج المعتم — والطرفان يستلمان الحمولة", async () => {
  const conv = await api("/api/conversations", {
    token: tA, body: { type: "group", name: "wx-test", members: ["wx_bob"] },
  });
  assert.equal(conv.status, 200);
  const convId = conv.data.id;

  const sA = await connectSocket(tA);
  const sB = await connectSocket(tB);
  sA.emit("join", { conversationId: convId });
  sB.emit("join", { conversationId: convId });
  await wait(300);

  const inst = "wxtestinstance000000000001";
  const gotA = collectMessages(sA, 1200);
  const gotB = collectMessages(sB, 1200);

  // 1) الجذري من Alice
  const rootEnv = { k: "app", a: "poll", i: inst, f: 1 };
  const rootSealed = await sealAppEnv(rootEnv);
  sA.emit("message", {
    conversationId: convId, ciphertext: rootSealed.ciphertext, iv: rootSealed.iv,
    type: "text", ts: Date.now() - 1000, key_version: 1, localId: "wxroot0001",
  });

  // 2) تحديث من Bob
  const updEnv = { k: "app", a: "poll", i: inst, p: { type: "vote", v: "wx_bob", o: 1 }, f: 2 };
  const updSealed = await sealAppEnv(updEnv);
  sB.emit("message", {
    conversationId: convId, ciphertext: updSealed.ciphertext, iv: updSealed.iv,
    type: "text", ts: Date.now(), key_version: 1, localId: "wxupd0001",
  });

  const [recvA, recvB] = await Promise.all([gotA.promise, gotB.promise]);
  assert.ok(recvA.length >= 2, "Alice استلمت الجذري والتحديث: " + recvA.length);
  assert.ok(recvB.length >= 2, "Bob استلم النسختين أيضًا");

  // zero-metadata: كل مظروف خارجي مفاتيحه ضمن المجموعة الموثقة — ولا حقل تطبيق/نوع/مرسل خارج المعتم
  for (const w of [...recvA, ...recvB]) {
    for (const k of Object.keys(w)) {
      assert.ok(WIRE_KEYS.has(k), "مفتاح سلك غير موثق: " + k);
    }
  }
  // صدى المرسل mine:true — نسخة الطرف mine غير صحيحة أو غائبة
  const rootAtA = recvA.find((w) => w.ciphertext === rootSealed.ciphertext);
  const rootAtB = recvB.find((w) => w.ciphertext === rootSealed.ciphertext);
  assert.ok(rootAtA && rootAtA.mine === true, "صدى الجذري لدى المرسل mine:true");
  assert.ok(rootAtB && !rootAtB.mine, "نسخة الطرف ليست mine");
  assert.equal(rootAtA.id, rootAtB.id, "نفس معرف الرسالة عند الجميع");

  // الحمولة تصل سليمة: فك المعتم عند الطرف يعيد الغلاف نفسه
  const envAtA = JSON.parse(C.unpadFromBucket(await C.decrypt(sharedKey, rootAtB.ciphertext, rootAtB.iv, null)));
  assert.equal(envAtA.k, "app");
  assert.equal(envAtA.a, "poll");
  assert.equal(envAtA.i, inst);
  const updAtA = recvA.find((w) => w.ciphertext === updSealed.ciphertext);
  assert.ok(updAtA, "التحديث وصل لAlice");
  const updDec = JSON.parse(C.unpadFromBucket(await C.decrypt(sharedKey, updAtA.ciphertext, updAtA.iv, null)));
  assert.deepEqual(updDec.p, { type: "vote", v: "wx_bob", o: 1 });

  sA.disconnect();
  sB.disconnect();
});
