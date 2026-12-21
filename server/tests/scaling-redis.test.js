"use strict";
/* ============================================================
   بوابة ADR-010 ت1+ت2 — تكامل حقيقي بنسختين خلف Redis
   ============================================================
   ت1: حزمة conv واحدة موزعة عبر النسختين — typing يعبر من عميل
       على النسخة A إلى عميل على النسخة B والعكس (محول Redis).
   ت2: عدادات authLimiter موحّدة عبر النسختين وتنجو من إعادة
       نشر إحداهما (المخزن المشترك في Redis لا الذاكرة).
   البيئة المتماثلة: قاعدتان جديدتان بنفس تسلسل الإنشاء ⇒ نفس
   معرف المحادثة (AUTOINCREMENT يمنح 1 على كلتيهما).
   يعمل فقط عند توفر REDIS_URL — خط CI مستقل بخدمة redis:
       cd server && REDIS_URL=redis://127.0.0.1:6379 npm run test:scaling
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { io } = require("socket.io-client");
const { generateKeyPairSync } = require("crypto");

const REDIS_URL = process.env.REDIS_URL || "";
const SERVER = path.join(__dirname, "..", "server.js");
const PORT_A = 3243, PORT_B = 3244;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitHealth(base, label) {
  for (let i = 0; i < 100; i++) {
    try { const r = await fetch(base + "/health"); if (r.ok) return; } catch { /* */ }
    await wait(100);
  }
  throw new Error(label + " لم يبدأ");
}

async function api(base, p, { method = "POST", token = null, body = null } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const r = await fetch(base + p, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const data = await r.json().catch(() => ({}));
  return { status: r.status, data };
}

function connectSocket(base, token) {
  const s = io(base, { auth: { token }, transports: ["websocket"], reconnection: false });
  return new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error("socket connect timeout")), 10000);
    s.on("connect", () => { clearTimeout(t); res(s); });
    s.on("connect_error", (e) => { clearTimeout(t); rej(e); });
  });
}

const userPk = () => generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  .publicKey.export({ type: "spki", format: "der" }).toString("base64");

test("بوابة ADR-010 ت1/ت2 — نسختان خلف Redis: عبور الحزمة ووحدانية العدّاد وبقاؤه بعد إعادة النشر", { skip: REDIS_URL ? false : "يتطلب REDIS_URL — يعمل في خط CI المستقل بخدمة redis" }, async () => {
  const TMP_A = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-scaling-a-"));
  const TMP_B = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-scaling-b-"));
  const BASE_A = `http://127.0.0.1:${PORT_A}`;
  const BASE_B = `http://127.0.0.1:${PORT_B}`;
  const envOf = (dir, port) => ({ ...process.env, PORT: String(port), DATA_DIR: dir, JWT_SECRET: "scaling-gate-1", AGENTS_ENABLED: "0", REDIS_URL });
  let childA = spawn(process.execPath, [SERVER], { cwd: path.join(__dirname, ".."), env: envOf(TMP_A, PORT_A), stdio: ["ignore", "pipe", "pipe"] });
  let childB = spawn(process.execPath, [SERVER], { cwd: path.join(__dirname, ".."), env: envOf(TMP_B, PORT_B), stdio: ["ignore", "pipe", "pipe"] });
  let logsA = "", logsB = "";
  childA.stdout.on("data", (d) => { logsA += d; });
  childA.stderr.on("data", (d) => { logsA += d; });
  childB.stdout.on("data", (d) => { logsB += d; });
  childB.stderr.on("data", (d) => { logsB += d; });
  let sA = null, sB = null;
  try {
    await waitHealth(BASE_A, "النسخة A");
    await waitHealth(BASE_B, "النسخة B");
    assert.ok(logsA.includes("[scaling]"), "النسخة A تعلن تفعيل التوسع");
    assert.ok(logsB.includes("[scaling]"), "النسخة B تعلن تفعيل التوسع");

    // إعداد متماثل: تسجيلان على كل نسخة (4 طلبات auth إجمالًا) ثم DM بقائمة أعضاء متطابقة
    const reg = async (base, name) => api(base, "/api/auth/register", { body: { username: name, password: "secret123", publicKey: userPk(), locale: "ar" } });
    const a1 = await reg(BASE_A, "sr_u1"), a2 = await reg(BASE_A, "sr_u2");
    const b1 = await reg(BASE_B, "sr_u1"), b2 = await reg(BASE_B, "sr_u2");
    for (const [lbl, r] of [["a1", a1], ["a2", a2], ["b1", b1], ["b2", b2]]) assert.equal(r.status, 200, lbl);
    const cA = await api(BASE_A, "/api/conversations", { token: a1.data.token, body: { type: "dm", members: ["sr_u2"] } });
    const cB = await api(BASE_B, "/api/conversations", { token: b1.data.token, body: { type: "dm", members: ["sr_u2"] } });
    assert.equal(cA.status, 200); assert.equal(cB.status, 200);
    assert.equal(cA.data.id, 1, "قاعدة جديدة: أول محادثة id=1");
    assert.equal(cB.data.id, 1, "الإعداد المتماثل يمنح المعرف ذاته على النسختين");

    // ===== ت1: عبور الحزمة عبر النسختين =====
    sA = await connectSocket(BASE_A, a1.data.token);
    sB = await connectSocket(BASE_B, b2.data.token);
    const recvB = new Promise((res) => sB.on("typing", res));
    sA.emit("typing", { conversationId: cA.data.id, isTyping: true });
    const got = await Promise.race([recvB, wait(8000).then(() => null)]);
    assert.ok(got, "ت1: typing عبر من النسخة A إلى النسخة B خلال المهلة");
    assert.equal(got.conversationId, 1);
    assert.equal(got.isTyping, true);

    // ===== ت2: عدّاد authLimiter موحّد (الحد 20/15د لكل IP) =====
    // المستهلك حتى الآن: 4 تسجيلات. 16 دخولًا فاشلًا على A يكمل العشرين،
    // فالطلب 21 على A وعلى B يرفض 429 — والمخزن واحد في Redis.
    const badLogin = (base) => api(base, "/api/auth/login", { body: { username: "sr_u1", password: "wrong-pass" } });
    for (let i = 0; i < 16; i++) {
      const r = await badLogin(BASE_A);
      assert.equal(r.status, 401, "دخول فاشل " + (i + 1));
    }
    const overA = await badLogin(BASE_A);
    assert.equal(overA.status, 429, "ت2: الطلب 21 على A يرفض 429");
    const crossB = await badLogin(BASE_B);
    assert.equal(crossB.status, 429, "ت2: نفس العدّاد على النسخة B يرفض 429");

    // إعادة نشر A: العدّاد يبقى في Redis فلا يُصفَّر
    childA.kill("SIGTERM");
    await wait(500);
    childA = spawn(process.execPath, [SERVER], { cwd: path.join(__dirname, ".."), env: envOf(TMP_A, PORT_A), stdio: ["ignore", "pipe", "pipe"] });
    childA.stdout.on("data", (d) => { logsA += d; });
    childA.stderr.on("data", (d) => { logsA += d; });
    await waitHealth(BASE_A, "النسخة A بعد إعادة النشر");
    const afterRestart = await badLogin(BASE_A);
    assert.equal(afterRestart.status, 429, "ت2: العدّاد ينجو من إعادة النشر (بوابة ADR-010 ت2)");

    // ===== تنظيف =====
    sA.disconnect(); sB.disconnect();
  } finally {
    if (sA) try { sA.disconnect(); } catch { /* */ }
    if (sB) try { sB.disconnect(); } catch { /* */ }
    for (const c of [childA, childB]) { try { c.kill("SIGTERM"); } catch { /* */ } }
    await wait(400);
    for (const d of [TMP_A, TMP_B]) { try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* */ } }
  }
});
