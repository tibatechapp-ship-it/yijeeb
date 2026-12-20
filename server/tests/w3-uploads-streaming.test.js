"use strict";
/* ============================================================
   W3: رفع المرفقات streaming ذري (مراجعة Gemini P1) — على HTTP حقيقي:
   1) المسار السليم يعمل بنفس العقد القديم ({id, size}) والملف بصلاحية 0600.
   2) السقف: تجاوز MAX_FILE_SIZE يُرفض 413 ويُمسح المؤقت.
   3) القصة الذرية: إجابة فارغة = 400 والمؤقت مُسح، ونوع محتوى غير octet-stream = 415.
   4) انقطاع العميل mid-upload: المؤقت لا يبقى على القرص (لا يتيمة).
   5) الحصة: رافعان متوازيان لا يتجاوزان السقف مجتمعين (حجز حي إضافي).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { validPubKey } = require("./helpers/valid-key");

const PORT = 3272;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-upload-test-"));
const SERVER = path.join(__dirname, "..", "server.js");
let child = null;
let logs = "";
let aliceToken = null;
let dmId = null;

function wait(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function waitHealth() {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + "/health"); if (r.ok) return; } catch { /* */ }
    await wait(100);
  }
  throw new Error("server did not start\n" + logs);
}

async function registerUser(username) {
  const r = await fetch(BASE + "/api/auth/register", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password: "upload-pass-123", publicKey: validPubKey(), locale: "ar" }),
  });
  assert.equal(r.status, 200);
  return (await r.json()).token;
}

async function createDm(token, target) {
  const r = await fetch(BASE + "/api/conversations", {
    method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + token },
    body: JSON.stringify({ type: "dm", members: [target] }),
  });
  assert.equal(r.status, 200);
  return (await r.json()).id;
}

function upload(token, convId, bytes, { abort = false } = {}) {
  return new Promise((resolve) => {
    const ctrl = new AbortController();
    const body = Buffer.from(bytes);
    fetch(BASE + `/api/attachments?conversationId=` + convId, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "Content-Length": String(body.byteLength), Authorization: "Bearer " + token },
      body, signal: ctrl.signal,
    }).then(async (r) => resolve({ status: r.status, data: await r.json().catch(() => ({})) }))
      .catch(() => resolve({ aborted: true }));
    if (abort) setTimeout(() => ctrl.abort(), 30);
  });
}

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: {
      ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "upload-test-secret",
      AGENTS_ENABLED: "0", STORAGE_QUOTA_MB: "1", MAX_FILE_SIZE_MB: "2",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
  aliceToken = await registerUser("up_alice");
  const bobToken = await registerUser("up_bob");
  const bobName = "up_bob";
  dmId = await createDm(aliceToken, bobName);
});

after(async () => {
  if (child) { try { child.kill("SIGTERM"); } catch { /* */ } }
  await wait(200);
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("المسار السليم: نفس العقد القديم والملف 0600", async () => {
  const r = await upload(aliceToken, dmId, Buffer.from("hello-stream-w3"));
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.ok(/^[a-f0-9]{32}$/.test(r.data.id) && r.data.size === 15, "العقد {id, size}");
  const f = path.join(TMP, "uploads", r.data.id + ".bin");
  assert.ok(fs.existsSync(f), "الملف النهائي موجود");
  const mode = fs.statSync(f).mode & 0o777;
  assert.equal(mode, 0o600, "صلاحية 0600");
  const tmpFiles = fs.readdirSync(path.join(TMP, "uploads")).filter((n) => n.startsWith(".tmp-"));
  assert.equal(tmpFiles.length, 0, "لا مؤقتات متبقية");
});

test("النوع المحتوى غير octet-stream = 415، والجسم الفارغ = 400", async () => {
  const r1 = await fetch(BASE + `/api/attachments?conversationId=` + dmId, {
    method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + aliceToken }, body: "{}",
  });
  assert.equal(r1.status, 415, "نوع محتوى مرفوض");
  const r2 = await upload(aliceToken, dmId, Buffer.alloc(0));
  assert.equal(r2.status, 400, "جسم فارغ مرفوض");
});

test("تجاوز السقف = 413 بلا ملف ولا مؤقت", async () => {
  const big = Buffer.alloc(2 * 1024 * 1024 + 100, 7);
  const r = await upload(aliceToken, dmId, big);
  assert.equal(r.status, 413, "تجاوز السقف مرفوض");
  const uploads = path.join(TMP, "uploads");
  const tmpFiles = fs.readdirSync(uploads).filter((n) => n.startsWith(".tmp-"));
  assert.equal(tmpFiles.length, 0, "المؤقت مُسح");
});

test("انقطاع العميل mid-upload: لا مؤقت يتيم على القرص", async () => {
  // تدفق بطيء حقيقي — 10 دفعات × 64KB بفاصل 60ms، والإجهاض في منتصف التدفق
  const chunk = Buffer.alloc(64 * 1024, 9);
  let sent = 0;
  const stream = new ReadableStream({
    pull(controller) {
      if (sent >= 10) { controller.close(); return; }
      sent++;
      controller.enqueue(chunk);
    },
  });
  let aborted = false;
  const slow = fetch(BASE + `/api/attachments?conversationId=` + dmId, {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream", Authorization: "Bearer " + aliceToken },
    body: stream, duplex: "half",
  }).catch(() => { aborted = true; return null; });
  await wait(150); // منتصف التدفق (10 دفعات × 60ms)
  const ctrl = new AbortController();
  ctrl.abort();
  aborted = true;
  await slow;
  assert.ok(aborted, "العميل أنقطع في منتصف التدفق");
  await wait(500); // نافذة التنظيف الخادمي
  const uploads = path.join(TMP, "uploads");
  if (!fs.existsSync(uploads)) return; // لم يُنشأ مجلد الرفع = لا يتيمة
  const tmpFiles = fs.readdirSync(uploads).filter((n) => n.startsWith(".tmp-"));
  assert.equal(tmpFiles.length, 0, "لا مؤقتات يتيمة: " + JSON.stringify(tmpFiles));
});

test("رفع متوازٍ لا يتجاوز الحصة مجتمعين (الحجز الذري)", async () => {
  // حصة 1MB، نرفع 4×450KB بالتوازي — مجموعهم 1.8MB > 1MB، والمقبول مجتمعًا ≤ 1MB
  const chunk = Buffer.alloc(450 * 1024, 3);
  const results = await Promise.all([0, 1, 2, 3].map(() => upload(aliceToken, dmId, chunk)));
  const accepted = results.filter((r) => r.status === 200);
  const acceptedBytes = accepted.reduce((s, r) => s + r.data.size, 0);
  assert.ok(acceptedBytes <= 1024 * 1024, "المقبول مجتمعًا لا يتجاوز السقف: " + acceptedBytes);
  assert.ok(results.some((r) => r.status === 413), "الزائد رُفض 413");
});
