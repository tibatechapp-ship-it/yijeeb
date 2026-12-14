"use strict";
/* ============================================================
   اختبار F5-ت19 (تكامل حقيقي): الغرف الدائمة برابط —
   إنشاء غرفة برمز، انضمام عبر قائمة انتظار المضيف (لا انضمام
   صامت)، قبول/رفض، تجديد الرابط يقتل القديم فورًا، والصلاحيات:
   القراءة/الإدارة للمضيف فقط — وroom:joined يصل عبر socket حقيقي.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { io } = require("socket.io-client");
const { generateKeyPairSync } = require("crypto");

const PORT = 3229;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-rooms-test-"));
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

let host = "", bob = "", carol = "", dave = "";
let roomId = 0, roomToken = "";

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "rooms-secret-123", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
  const users = {};
  // مفتاح عام فريد لكل مستخدم — العنوان المشتق منه فريد فلا تعارض تسجيل
  const userPk = () => generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey.export({ type: "spki", format: "der" }).toString("base64");
  for (const [k, name] of [["host", "rm_host"], ["bob", "rm_bob"], ["carol", "rm_carol"], ["dave", "rm_dave"]]) {
    const r = await api("/api/auth/register", { body: { username: name, password: "secret123", publicKey: userPk(), locale: "ar" } });
    assert.equal(r.status, 200, name);
    users[k] = r.data.token;
  }
  host = users.host; bob = users.bob; carol = users.carol; dave = users.dave;
});

after(async () => {
  if (child) { try { child.kill("SIGTERM"); } catch { /* */ } await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("إنشاء غرفة دائمة تُرجع رمزًا، والقراءة للمضيف فقط", async () => {
  const bad = await api("/api/rooms", { token: host, body: {} });
  assert.equal(bad.status, 400, "بلا اسم → رفض");

  const r = await api("/api/rooms", { token: host, body: { name: "غرفة دائمة" } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  roomId = r.data.id;
  roomToken = r.data.token;
  assert.ok(Number.isInteger(roomId) && roomId > 0);
  assert.match(roomToken, /^[a-f0-9]{32}$/);

  const link = await api(`/api/rooms/${roomId}/link`, { method: "GET", token: host });
  assert.equal(link.status, 200);
  assert.equal(link.data.token, roomToken);

  // غير المضيف: لا قراءة ولا إنشاء ولا إدارة
  assert.equal((await api(`/api/rooms/${roomId}/link`, { method: "GET", token: bob })).status, 403);
  assert.equal((await api(`/api/rooms/${roomId}/link`, { method: "POST", token: bob, body: {} })).status, 403);
  assert.equal((await api(`/api/rooms/${roomId}/requests`, { method: "GET", token: bob })).status, 403);
});

test("الانضمام عبر الرابط = طلب في الانتظار — لا انضمام صامت", async () => {
  const join = await api(`/api/rooms/join/${roomToken}`, { token: bob, body: {} });
  assert.equal(join.status, 200);
  assert.equal(join.data.status, "pending");
  assert.equal(join.data.conversationId, roomId);

  // بوب ليس عضوًا بعد
  const convs = await api("/api/conversations", { method: "GET", token: bob });
  assert.ok(!convs.data.conversations.some((c) => c.id === roomId), "لا عضوية قبل موافقة المضيف");

  // طلب مكرر يبقى واحدًا معلقًا (قائمة المضيف تُظهره مرة)
  await api(`/api/rooms/join/${roomToken}`, { token: bob, body: {} });
  const reqs = await api(`/api/rooms/${roomId}/requests`, { method: "GET", token: host });
  assert.equal(reqs.status, 200);
  const pending = reqs.data.requests.filter((r) => r.user_id);
  assert.equal(pending.length, 1);
  assert.equal(pending[0].username, "rm_bob");

  // رمز تالف → 404
  assert.equal((await api("/api/rooms/join/" + "0".repeat(32), { token: carol, body: {} })).status, 404);
});

test("قبول المضيف يضيف العضو + رمز توجيه + room:joined عبر socket حقيقي", async () => {
  const s = await connectSocket(bob);
  let joined = null;
  s.on("room:joined", (p) => { joined = p; });
  try {
    const reqs = await api(`/api/rooms/${roomId}/requests`, { method: "GET", token: host });
    const req = reqs.data.requests.find((r) => r.username === "rm_bob");
    assert.ok(req, "طلب بوب موجود");
    const dec = await api(`/api/rooms/${roomId}/requests/${req.id}`, { token: host, body: { decision: "approve" } });
    assert.equal(dec.status, 200);

    for (let i = 0; i < 40 && !joined; i++) await wait(100);
    assert.ok(joined, "room:joined وصل عبر socket");
    assert.equal(joined.conversationId, roomId);

    // العضوية فعلًا + رمز توجيه شخصي يعمل
    const convs = await api("/api/conversations", { method: "GET", token: bob });
    const conv = convs.data.conversations.find((c) => c.id === roomId);
    assert.ok(conv, "بوب صار عضوًا");
    assert.ok(conv.token, "رمز توجيه شخصي مُنشأ");
    const byTk = await api("/api/conversations/by-token/" + conv.token, { method: "GET", token: bob });
    assert.equal(byTk.status, 200);

    // القرار الثاني على نفس الطلب مرفوض
    const again = await api(`/api/rooms/${roomId}/requests/${req.id}`, { token: host, body: { decision: "approve" } });
    assert.equal(again.status, 409);
  } finally {
    s.disconnect();
    await wait(200);
  }
});

test("رفض المضيف يمنع العضوية — ويمكن إعادة تقديم الطلب", async () => {
  const j = await api(`/api/rooms/join/${roomToken}`, { token: dave, body: {} });
  assert.equal(j.data.status, "pending");
  const reqs = await api(`/api/rooms/${roomId}/requests`, { method: "GET", token: host });
  const req = reqs.data.requests.find((r) => r.username === "rm_dave");
  const dec = await api(`/api/rooms/${roomId}/requests/${req.id}`, { token: host, body: { decision: "reject" } });
  assert.equal(dec.status, 200);
  const convs = await api("/api/conversations", { method: "GET", token: dave });
  assert.ok(!convs.data.conversations.some((c) => c.id === roomId), "المرفوض ليس عضوًا");
  // إعادة التقديم تعود للانتظار (قرار موثق: الرفض ليس حظرًا دائمًا)
  const j2 = await api(`/api/rooms/join/${roomToken}`, { token: dave, body: {} });
  assert.equal(j2.data.status, "pending");
  const reqs2 = await api(`/api/rooms/${roomId}/requests`, { method: "GET", token: host });
  assert.ok(reqs2.data.requests.some((r) => r.username === "rm_dave"), "الطلب معلق من جديد");
});

test("تجديد الرابط يقتل القديم فورًا — وضمان الرابط يعيد الموجود", async () => {
  const rot = await api(`/api/rooms/${roomId}/link/rotate`, { method: "POST", token: host, body: {} });
  assert.equal(rot.status, 200);
  const newToken = rot.data.token;
  assert.notEqual(newToken, roomToken);

  // القديم ميت
  assert.equal((await api(`/api/rooms/join/${roomToken}`, { token: carol, body: {} })).status, 404);
  // الجديد يعمل
  const j = await api(`/api/rooms/join/${newToken}`, { token: carol, body: {} });
  assert.equal(j.data.status, "pending");

  // ضمان الرابط (مجموعة قديمة) يعيد الموجود لا يبدّله
  const ensure = await api(`/api/rooms/${roomId}/link`, { method: "POST", token: host, body: {} });
  assert.equal(ensure.status, 200);
  assert.equal(ensure.data.existed, true);
  assert.equal(ensure.data.token, newToken);
  roomToken = newToken;
});
