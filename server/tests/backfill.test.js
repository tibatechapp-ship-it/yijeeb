"use strict";
/* ============================================================
   اختبار F5-ت9-ج (تكامل حقيقي): الباكفيل التزايدي عند عودة الاتصال —
   نمط TangSengDaoDao المُكيَّف مع Zero Metadata. جهاز A يفقد الاتصال،
   الطرف B يرسل رسائل (بينها زوالية قصيرة الأجل)، A يعود ويجلب الفائت
   بعد مؤشر آخر معرف معروض بترتيب تصاعدي؛ الزوالية المنتهية مستبعدة
   (H-03)، وشكل استجابة after مطابق لنمط before بالحقول (صفر ميتاداتا
   جديدة)، والمؤشرات غير الصالحة تُرفض، وإعادة الانضمام تعيد تدفق
   الرسائل الحية (hybrid) والباكفيل بعد معرف رسالة حية لا يعيد شيئًا.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { io } = require("socket.io-client");

const PORT = 3233;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-backfill-test-"));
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

// مستمع رسالة واحدة نظيف — يُنزَل بعد الحل فلا تتلوث الاختبارات التالية
function nextMessage(socket, timeout = 8000) {
  return new Promise((res, rej) => {
    const t = setTimeout(() => { socket.off("message", h); rej(new Error("message wait timeout")); }, timeout);
    const h = (m) => { clearTimeout(t); socket.off("message", h); res(m); };
    socket.on("message", h);
  });
}

// مفتاح ECDH فريد لكل مستخدم — مفتاح متكرر ينتج عنوانًا مشتقًا متطابقًا (409)
function uniquePubKey() {
  const e = crypto.createECDH("prime256v1");
  e.generateKeys();
  return e.getPublicKey(null, "uncompressed").toString("base64");
}

// حمولة سلك دنيا صالحة — الخادم يخزن المعتم كما هو
function wire(txt, extra = {}) {
  return {
    conversationId: convId,
    ciphertext: Buffer.from("x:" + txt).toString("base64"),
    iv: Buffer.from("iv").toString("base64"),
    type: "text",
    ts: Date.now(),
    localId: "bf" + Math.random().toString(36).slice(2, 10),
    ...extra,
  };
}

const dec = (m) => Buffer.from(m.ciphertext, "base64").toString("utf8");

let tA = "", tB = "", convId = 0, sockA = null, sockB = null;

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "backfill-secret-123", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
  const ra = await api("/api/auth/register", {
    body: { username: "bf_alice", password: "secret123", publicKey: uniquePubKey(), locale: "ar" },
  });
  assert.equal(ra.status, 200);
  tA = ra.data.token;
  const rb = await api("/api/auth/register", {
    body: { username: "bf_bob", password: "secret123", publicKey: uniquePubKey(), locale: "ar" },
  });
  assert.equal(rb.status, 200);
  tB = rb.data.token;
  const cv = await api("/api/conversations", { token: tA, body: { type: "dm", members: ["bf_bob"] } });
  assert.equal(cv.status, 200);
  convId = cv.data.id;
  sockA = await connectSocket(tA);
  sockB = await connectSocket(tB);
  sockA.emit("join", { conversationId: convId });
  sockB.emit("join", { conversationId: convId });
  await wait(300);
});

after(async () => {
  if (child) { try { child.kill("SIGTERM"); } catch { /* */ } await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("ت9-ج: الباكفيل بعد القطع — الفائت تصاعديًا والزوالية المنتهية مستبعدة", async () => {
  // خط الأساس: رسالة حية تصل A قبل القطع — مؤشرها آخر معرف معروض
  sockB.emit("message", wire("msg1"));
  const m1 = await nextMessage(sockA);
  assert.ok(Number.isInteger(m1.id) && m1.id > 0);
  // A يفقد الاتصال
  sockA.disconnect();
  await wait(200);
  // B يرسل فائتين + زوالية ثانية واحدة
  sockB.emit("message", wire("msg2"));
  sockB.emit("message", wire("msg3"));
  sockB.emit("message", wire("msg4-ttl", { ephemeral_ttl: 1 }));
  await wait(1500); // تجاوز عمر الزوالية (ثانية) + هامش حذف الخادم
  // A يعود وينضم من جديد (الاتصال الجديد بلا غرف خادمية)
  sockA.connect();
  await wait(400);
  sockA.emit("join", { conversationId: convId });
  await wait(200);
  // الباكفيل بعد المؤشر: فائتان بترتيب تصاعدي، الزوالية المحذوفة ليست بينهما
  const r1 = await api(`/api/conversations/${convId}/messages?after=${m1.id}`, { method: "GET", token: tA });
  assert.equal(r1.status, 200);
  assert.equal(r1.data.hasMore, false);
  const texts = r1.data.messages.map(dec);
  assert.deepEqual(texts, ["x:msg2", "x:msg3"]);
  const ids = r1.data.messages.map((m) => m.id);
  assert.ok(ids[0] < ids[1], "backfill must be ascending");
  // العضوية الفردية: نفس المؤشر مرة ثانية = نفس النتيجة (بلا تكرار خادمي)
  const r2 = await api(`/api/conversations/${convId}/messages?after=${m1.id}`, { method: "GET", token: tA });
  assert.deepEqual(r2.data.messages.map((m) => m.id), ids);
});

test("ت9-ج: شكل استجابة after مطابق لنمط before بالحقول — صفر حقول جديدة", async () => {
  const rb = await api(`/api/conversations/${convId}/messages`, { method: "GET", token: tA });
  assert.equal(rb.status, 200);
  const ra = await api(`/api/conversations/${convId}/messages?after=1`, { method: "GET", token: tA });
  assert.equal(ra.status, 200);
  assert.ok(ra.data.messages.length > 0 && rb.data.messages.length > 0);
  assert.deepEqual(Object.keys(ra.data.messages[0]).sort(), Object.keys(rb.data.messages[0]).sort());
  assert.deepEqual(Object.keys(ra.data).sort(), Object.keys(rb.data).sort());
});

test("ت9-ج: المؤشرات غير الصالحة تُرفض 400", async () => {
  for (const q of ["after=0", "after=-3", "after=abc", "after=1.5", "before=1&after=2"]) {
    const r = await api(`/api/conversations/${convId}/messages?${q}`, { method: "GET", token: tA });
    assert.equal(r.status, 400, q);
  }
});

test("ت9-ج: after عند آخر معرف معروض يعيد فارغًا — لا تكرار بعد الباكفيل", async () => {
  const all = await api(`/api/conversations/${convId}/messages`, { method: "GET", token: tA });
  const newest = all.data.messages[all.data.messages.length - 1].id;
  const r = await api(`/api/conversations/${convId}/messages?after=${newest}`, { method: "GET", token: tA });
  assert.equal(r.status, 200);
  assert.deepEqual(r.data.messages, []);
  assert.equal(r.data.hasMore, false);
});

test("ت9-ج: حصر العضوية — غير العضو لا يرى باكفيل المحادثة", async () => {
  const rc = await api("/api/auth/register", {
    body: { username: "bf_eve", password: "secret123", publicKey: uniquePubKey(), locale: "ar" },
  });
  assert.equal(rc.status, 200);
  const r = await api(`/api/conversations/${convId}/messages?after=1`, { method: "GET", token: rc.data.token });
  assert.equal(r.status, 403);
});

test("ت9-ج: hybrid — إعادة الانضمام تعيد تدفق الرسائل الحية، والباكفيل بعد معرف رسالة حية فارغ", async () => {
  sockB.emit("message", wire("msg5-live"));
  const m5 = await nextMessage(sockA, 10000);
  assert.ok(dec(m5).includes("msg5-live"));
  // ما وصل حيًّا لا يعيده الباكفيل — إزالة التكرار على مستوى المؤشر نفسه
  const r = await api(`/api/conversations/${convId}/messages?after=${m5.id}`, { method: "GET", token: tA });
  assert.equal(r.status, 200);
  assert.deepEqual(r.data.messages, []);
});
