"use strict";
/* ============================================================
   اختبار انتهاء مهلة جلسة الربط (WS-3.2c / M2.3) — خادم بمهلة
   قصيرة (120ms): start → انتظار → claim/poll → 410، والجلسة
   تُنظَّف من الذاكرة (بلا أثر بعدها).
   ============================================================ */
const test = require("node:test");
const { validPubKey } = require("./helpers/valid-key");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const C = require("../../app/crypto.js");

const PORT = 3249;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-devlink-exp-"));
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

let t = null;
let OWNER = "";

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "dev-link-exp-123", AGENTS_ENABLED: "0", DEVICE_LINK_TTL_MS: "120" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
  OWNER = "link_exp_" + Date.now().toString(36);
  const r = await api("/api/auth/register", { body: { username: OWNER, password: "secret123", publicKey: validPubKey() } });
  assert.equal(r.status, 200);
  t = r.data.token;
});

after(async () => {
  if (child) { try { child.kill("SIGTERM"); } catch { /* */ } await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("انتهاء المهلة: claim بعد المهلة → 410 ويحذف الجلسة، فpoll → 404 وبدء نفس linkId يعمل من جديد", async () => {
  const kp = await C.genKeypair();
  const L = "exp0-" + require("crypto").randomBytes(12).toString("hex");
  const s = await api("/api/auth/devices/link/start", { token: t, body: { linkId: L, pub: kp.publicKey } });
  assert.equal(s.status, 200);
  assert.equal(s.data.ttlMs, 120, "المهلة من البيئة كما هي لقابلية الاختبار");
  await wait(200); // تجاوز المهلة (120ms)
  // أول لمسة للجلسة المنتهية: 410 دقيقة + حذفها من الذاكرة
  const c = await api("/api/auth/devices/link/claim", { token: t, body: { linkId: L, pub: kp.publicKey, owner: OWNER } });
  assert.equal(c.status, 410);
  // الجلسة حُذفت عند أول لمسة — poll اللاحق يجدها مجهولة (404)
  const p = await api("/api/auth/devices/link/" + L, { method: "GET", token: t });
  assert.equal(p.status, 404);
  // نظافة الذاكرة: لا أثر — بدء نفس الـlinkId من جديد يعمل فورًا (بلا 429 من السقف)
  const kp2 = await C.genKeypair();
  const s2 = await api("/api/auth/devices/link/start", { token: t, body: { linkId: L, pub: kp2.publicKey } });
  assert.equal(s2.status, 200);
});

test("نبض المالك يمدّ المهلة: start متكرر يُبقي الجلسة حية ثم claim تنجح", async () => {
  const kp = await C.genKeypair();
  const kpB = await C.genKeypair();
  const L = "beat-" + require("crypto").randomBytes(12).toString("hex");
  await api("/api/auth/devices/link/start", { token: t, body: { linkId: L, pub: kp.publicKey } });
  // نبضات كل 60ms لثلاث مرات — تبقي الجلسة فوق مهلة 120ms
  await api("/api/auth/devices/link/start", { token: t, body: { linkId: L, pub: kp.publicKey } });
  await wait(60);
  await api("/api/auth/devices/link/start", { token: t, body: { linkId: L, pub: kp.publicKey } });
  await wait(60);
  const c = await api("/api/auth/devices/link/claim", { token: t, body: { linkId: L, pub: kpB.publicKey, owner: OWNER } });
  assert.equal(c.status, 200);
  const p = await api("/api/auth/devices/link/" + L, { method: "GET", token: t });
  assert.equal(p.data.claimed, true);
});
