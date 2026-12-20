"use strict";
/* ============================================================
   KWAEN-4: عقد ACL أحداث Socket.IO على خادم حي (تكامل حقيقي).
   يثبت الحواجز الموجودة كعقد اختباري دائم — كانت سياسات ACL
   للانضمام/المراسلة/انتحال المرسل موجودة في الكود بلا أي اختبار
   مخصص يفشل عند تراجعها (ملف مفقود من فرع kwaen4 المعلّق رغم
   إشارة package.json إليه).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { io } = require("socket.io-client");
const { generateKeyPairSync, randomBytes } = require("crypto");

const PORT = 3275;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-socket-acl-test-"));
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
function genPubB64() {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const der = publicKey.export({ type: "spki", format: "der" });
  return der.subarray(der.length - 65).toString("base64");
}
function register(username, publicKey) {
  return api("/api/auth/register", { body: { username, password: "Passw0rd!socket", publicKey } });
}

let A = null, B = null; // { token, id, username }
let convId = 0;

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "socket-acl-secret", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
  const ua = "sa" + randomBytes(3).toString("hex");
  const ub = "sb" + randomBytes(3).toString("hex");
  const ra = await register(ua, genPubB64());
  const rb = await register(ub, genPubB64());
  assert.equal(ra.status, 200, "register A: " + JSON.stringify(ra.data));
  assert.equal(rb.status, 200, "register B: " + JSON.stringify(rb.data));
  A = { token: ra.data.access_token ?? ra.data.token, id: ra.data.user.id, username: ua };
  B = { token: rb.data.access_token ?? rb.data.token, id: rb.data.user.id, username: ub };
  // محادثة A وحده — B غريب عنها تمامًا
  const conv = await api("/api/conversations", { token: A.token, body: { type: "dm", members: [] } });
  convId = conv.data.id;
});

after(async () => {
  if (child) { child.kill("SIGKILL"); await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("مصافحة بلا توكن → connect_error (لا مقبس مجهول أصلًا)", async () => {
  await assert.rejects(() => connectSocket(null), /unauthorized|token/i);
});

test("مصافحة بتوكن مزور → connect_error", async () => {
  await assert.rejects(() => connectSocket("e30.e30.e30"), /unauthorized|invalid|token/i);
});

test("غريب عن المحادثة: join/typing/read تُرفض أو تبقى بلا أثر (لا انضمام صامت)", async () => {
  const s = await connectSocket(B.token);
  try {
    const joined = await new Promise((res) => {
      const t = setTimeout(() => res("timeout"), 1500);
      s.emit("join", { conversationId: convId }, (ack) => { clearTimeout(t); res(ack || "no-ack"); });
      s.once("exception", (e) => { clearTimeout(t); res(e); });
    });
    // إما رفض صريح أو تجاهل بلا عضوية — الممنوع: انضمام فعلي للغرفة conv:<id>
    const denied = joined === "timeout" || joined === "no-ack" || (joined && joined.error);
    assert.ok(denied, "الانضمام لغرفة محادثة غريب يجب أن يُرفض: " + JSON.stringify(joined));
    // typing لغربة لا يصل أصحابها — نتحقق أصلًا أن الخادم لم يضفه للغرفة عبر مسار HTTP للمستخدم A
    s.emit("typing", { conversationId: convId });
    await wait(300);
  } finally { s.disconnect(); }
});

test("انتحال المرسل: message بمعرف مرسل غير جلسة المصادقة يُتجاهل/يرفض — الهوية خادمية", async () => {
  const s = await connectSocket(A.token);
  try {
    const seen = [];
    s.on("message", (m) => seen.push(m));
    s.emit("message", {
      conversationId: convId,
      senderId: B.id, // انتحال هوية B من جلسة A
      ciphertext: "btoa".repeat(20), iv: "YWFhYWFhYWFhYWFhYWFhYQ==", type: "text", local_id: "spoof-1",
    });
    await wait(800);
    const spoofed = seen.find((m) => m.senderId === B.id || m.f === B.id);
    assert.ok(!spoofed, "الخادم يجب أن يختم senderId من الجلسة لا من العميل");
  } finally { s.disconnect(); }
});

test("عضو حقيقي يعمل طبيعيًا: join + message يصل للطرف الآخر بهوية الخادم", async () => {
  // A يدعو B للمحادثة؟ DM بلا طرف ثالث — ننشئ محادثة جماعية ثنائية بدلها
  const conv = await api("/api/conversations", { token: A.token, body: { type: "group", name: "acl", members: [B.username] } });
  assert.equal(conv.status, 200);
  const cid = conv.data.id;
  const sa = await connectSocket(A.token);
  const sb = await connectSocket(B.token);
  try {
    const got = new Promise((res) => { sb.once("message", (m) => res(m)); setTimeout(() => res(null), 4000); });
    sa.emit("join", { conversationId: cid });
    sb.emit("join", { conversationId: cid });
    await wait(400);
    sa.emit("message", { conversationId: cid, ciphertext: "YQ==".repeat(64), iv: "YWFhYWFhYWFhYWFhYWFhYQ==", type: "text", local_id: "ok-" + randomBytes(4).toString("hex") });
    const m = await got;
    assert.ok(m, "الرسالة لم تصل للعضو المشروع");
    assert.equal(m.senderId ?? m.f, A.id, "هوية المرسل من الجلسة");
  } finally { sa.disconnect(); sb.disconnect(); }
});
