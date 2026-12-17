"use strict";
/* ============================================================
   اختبار F5-ت24 (تكامل حقيقي): لوحة إدارة الأجهزة —
   سجل أحداث الأجهزة (تسجيل/دخول/إبطال) + آخر ظهور حي يتحدث
   عند اتصال socket، والعزل: أحداث كل مستخدم تظهر لصاحبها فقط.
   ============================================================ */
const test = require("node:test");
const { validPubKey } = require("./helpers/valid-key");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { generateKeyPairSync } = require("crypto");
const { io } = require("socket.io-client");

const PORT = 3227;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-devevents-test-"));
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

// مفتاح عام حقيقي للجهاز (ECDH P-256 بصيغة SPKI) — يمر تحقق الخادم
function devicePublicKey() {
  const kp = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return kp.publicKey.export({ type: "spki", format: "der" }).toString("base64");
}

function connectSocket(token) {
  const s = io(BASE, { auth: { token }, transports: ["websocket"], reconnection: false });
  return new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error("socket connect timeout")), 10000);
    s.on("connect", () => { clearTimeout(t); res(s); });
    s.on("connect_error", (e) => { clearTimeout(t); rej(e); });
  });
}

let t1 = "", t2 = "", tb = "";
const D1 = "dev-events-aaa1";
const D2 = "dev-events-bbb2";

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "devevents-secret-123", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
  const reg = await api("/api/auth/register", {
    body: { username: "ev_alice", password: "secret123", publicKey: validPubKey(), locale: "ar",
      device: { id: D1, name: "Chrome · Linux", platform: "Linux x86_64", public_key: devicePublicKey() } },
  });
  assert.equal(reg.status, 200, JSON.stringify(reg.data));
  t1 = reg.data.token;
  // دخول ثانٍ بنفس الجهاز → حدث login إضافي (touchDevice لا يكرر registered)
  const lg = await api("/api/auth/login", { body: { username: "ev_alice", password: "secret123",
    device: { id: D1, name: "Chrome · Linux", platform: "Linux x86_64", public_key: devicePublicKey() } } });
  assert.equal(lg.status, 200);
  t2 = lg.data.token;
  // مستخدم آخر للتحقق من العزل
  const rb = await api("/api/auth/register", { body: { username: "ev_bob", password: "secret123", publicKey: validPubKey(), locale: "ar" } });
  assert.equal(rb.status, 200);
  tb = rb.data.token;
});

after(async () => {
  if (child) { try { child.kill("SIGTERM"); } catch { /* */ } await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("أحداث الجهاز تُسجل: تسجيل + دخولان، والأحدث أولًا", async () => {
  const r = await api("/api/auth/devices/events", { method: "GET", token: t1 });
  assert.equal(r.status, 200);
  const evs = r.data.events;
  assert.ok(Array.isArray(evs) && evs.length >= 3, "ثلاثة أحداث على الأقل");
  assert.equal(evs[0].event, "login"); // الأحدث أولًا
  const kinds = evs.map((e) => e.event);
  assert.ok(kinds.filter((k) => k === "login").length >= 2);
  assert.ok(kinds.includes("registered"));
  const regEv = evs.find((e) => e.event === "registered");
  assert.equal(regEv.device_id, D1);
  assert.equal(regEv.device_name, "Chrome · Linux");
});

test("اتصال socket يحدّث آخر ظهور للجهاز المرتبط بالجلسة", async () => {
  const before = await api("/api/auth/devices", { method: "GET", token: t1 });
  const dev = before.data.devices.find((d) => d.id === D1);
  assert.ok(dev, "الجهاز مسجل");
  const seen0 = dev.last_seen_at;
  await wait(20);
  const s = await connectSocket(t1);
  try {
    await wait(400);
    const after = await api("/api/auth/devices", { method: "GET", token: t2 });
    const dev2 = after.data.devices.find((d) => d.id === D1);
    assert.ok(dev2.last_seen_at > seen0, `آخر الظهور تقدم (${seen0} → ${dev2.last_seen_at})`);
  } finally {
    s.disconnect();
    await wait(200);
  }
});

test("إبطال جهاز يسجل حدث revoked — والعزل: أحداث مستخدم آخر لا تظهر", async () => {
  // جهاز ثانٍ لأليس ثم إبطاله
  const lg2 = await api("/api/auth/login", { body: { username: "ev_alice", password: "secret123",
    device: { id: D2, name: "Firefox · Android", platform: "Android", public_key: devicePublicKey() } } });
  assert.equal(lg2.status, 200);
  const rev = await api("/api/auth/devices/" + D2, { method: "DELETE", token: t1 });
  assert.equal(rev.status, 200);

  const r = await api("/api/auth/devices/events", { method: "GET", token: t1 });
  const kinds = r.data.events.map((e) => e.event);
  assert.ok(kinds.includes("revoked"), "حدث الإبطال مسجل");
  const revokedEv = r.data.events.find((e) => e.event === "revoked" && e.device_id === D2);
  assert.ok(revokedEv, "حدث الإبطال مرتبط بالجهاز الثاني");
  assert.equal(revokedEv.device_name, "Firefox · Android");

  // بوب يرى قائمة فارغة فقط — لا تسريب لأحداث أليس إطلاقًا
  const rb = await api("/api/auth/devices/events", { method: "GET", token: tb });
  assert.equal(rb.status, 200);
  assert.deepEqual(rb.data.events, []);
});
