"use strict";
/* ============================================================
   YJ-15 — إغلاق تنبيهات CodeQL (ADR-009): كل تنبيه إما إصلاح
   مُثبت باختبار هنا أو إيجابي كاذب بحجة موثقة في ADR-009.
   1) أول تسجيل bundle بلا SPK موقعة: 400 (كان bypass محتملًا).
   2) أول bundle بـSPK موقعة: 200 — ثم تحديث OPK بلا SPK: 200.
   3) مفتاح VAPID يُكتب ذريًا بصلاحية 0600 وبلا ملفات .tmp متبقية.
   4) حشو التمويه: توزيع الأحرف منتظم إحصائيًا (عينات رفض).
   5) أنماط التحصين الثابتة في المصادر (webxdc/sw/crypto/push/tools).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { validPubKey } = require("./helpers/valid-key");
const C = require("../../app/crypto.js");

// ── جزء الإصلاحات على مستوى العملية (push.js + crypto.js) ──
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-codeql-fixes-"));
process.env.DATA_DIR = TMP;

const push = require("../push.js");

test.before(async () => {
  // مفتاحا VAPID والقاعدة في مجلد مؤقت — push.init يولّد ويكتب ذريًا
  push.init();
});

test("YJ-15: مفتاح VAPID بصلاحية 0600 فور الكتابة وبلا ملف .tmp متبقٍ", () => {
  const keyFile = path.join(TMP, "vapid.json");
  // قراءة الحالة بنفس الاستدعاء (statSync فقط) — بلا نمط existsSync ثم قراءة
  // (سباق ملفات رصده CodeQL على هذا الاختبار ذاته — نمط يجب ألا يتكرر حتى هنا)
  let st = null;
  try { st = fs.statSync(keyFile); } catch { /* غائب */ }
  assert.ok(st, "ملف المفاتيح موجود");
  assert.equal(st.mode & 0o777, 0o600, "الصلاحية 0600 من اللحظة الأولى — لا نافذة قراءة عالمية");
  assert.equal(fs.existsSync(keyFile + ".tmp"), false, "لا مخلفات tmp — الكتابة أعادت التسمية");
  const keys = JSON.parse(fs.readFileSync(keyFile, "utf8"));
  assert.ok(keys.publicKey && keys.privateKey, "مفتاحان صالحان");
  assert.equal(push.vapidPublicKey(), keys.publicKey, "الخادم يستخدم المفتاح المكتوب");
});

test("YJ-15: حشو التمويه منتظم إحصائيًا بأخذ عينات الرفض", () => {
  const ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const N = ALPHA.length; // 64 — اليوم تقسم 256 فلا انحياز، والنمط مثبت لأي طول
  const counts = new Array(N).fill(0);
  const ITER = 200;
  const orig = JSON.stringify({ m: "سلام".repeat(2) });
  for (let i = 0; i < ITER; i++) {
    const r = C.padToBucket(orig, [512], null);
    assert.ok(r.bucket === 512, "دلو الهدف");
    const obj = JSON.parse(r.container);
    const filler = obj.c.slice(obj.n);
    assert.equal(C.unpadFromBucket(r.container), orig, "إلغاء الحشو يعيد الأصل");
    for (const ch of filler) counts[ALPHA.indexOf(ch)]++;
  }
  const total = counts.reduce((a, b) => a + b, 0);
  const expected = total / N;
  const max = Math.max(...counts), min = Math.min(...counts);
  assert.ok(min > 0, "كل الأحرف الـ64 ظهرت — لا غياب انحيازي");
  assert.ok(max < expected * 1.25 && min > expected * 0.75,
    `الانتظام ضمن ±25% (متوقع ${expected.toFixed(0)}، أعلى ${max}، أدنى ${min})`);
});

test("YJ-15: أنماط التحصين مثبتة في المصادر (لا تراجع صامت)", () => {
  const root = path.join(__dirname, "..", "..");
  const read = (p) => fs.readFileSync(path.join(root, p), "utf8");
  const list = read("app/webxdc/list/app.js");
  const poll = read("app/webxdc/poll/app.js");
  const sw = read("app/sw.js");
  const cryptoSrc = read("app/crypto.js");
  const pushSrc = read("server/push.js");
  const toolsSrc = read("server/agents/execution/tools.js");
  assert.ok(list.includes("Object.create(null)"), "القائمة: حالة بلا نموذج أولي");
  assert.ok(poll.includes("votes: Object.create(null)"), "الاستفتاء: أصوات بلا نموذج أولي");
  assert.ok(list.includes("KEY_OK.test(p.id)") && poll.includes("KEY_OK.test(v)"),
    "قائمة السماح الصريحة KEY_OK مثبتة على كل كتابة بأصل من رسالة (YJ-15b)");
  assert.ok(list.includes("/^[A-Za-z0-9_-]{1,64}$/") && poll.includes("/^[A-Za-z0-9_-]{1,64}$/"),
    "نمط القائمة السماحية نفسه في التطبيقين — لا تفسد خريطة مفاتيح");
  assert.ok(sw.includes("e.origin && e.origin !== self.location.origin"), "عامل الخدمة: فحص المصدر");
  assert.ok(sw.includes("origin-not-allowed"), "عامل الخدمة: قصر الجلب على أصل التطبيق");
  assert.ok(cryptoSrc.includes("function fillerIndex") && cryptoSrc.includes("256 % n"),
    "crypto: سحب الحشو بعينات الرفض");
  assert.ok(pushSrc.includes("mode: 0o600") && pushSrc.includes("renameSync"), "push: كتابة ذرية 0600");
  assert.ok(toolsSrc.includes("renameSync(tmp, p)") && toolsSrc.includes("mode: 0o600"), "tools: كتابة ذرية 0600");
});

// ── جزء الخادم الحقيقي (spawn) — مسار prekeys عبر HTTP ──
const PORT = 3271;
const BASE = `http://127.0.0.1:${PORT}`;
const SERVER_TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-codeql-fixes-srv-"));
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

let token = "", sg = null, spk = null;

test.before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: SERVER_TMP, JWT_SECRET: "codeql-fixes-secret", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
  sg = await C.genEcdsaKeypair();
  spk = await C.genKeypair();
});

test.after(async () => {
  if (child) { try { child.kill("SIGTERM"); } catch { /* */ } await wait(300); }
  try { fs.rmSync(SERVER_TMP, { recursive: true, force: true }); } catch { /* */ }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("YJ-15: التسجيل للحصول على توكن", async () => {
  const u = await api("/api/auth/register", { body: { username: "y15_user", password: "y15-pass-1", publicKey: validPubKey(), locale: "ar" } });
  assert.equal(u.status, 200, "تسجيل مستخدم YJ-15");
  token = u.data.token;
});

test("YJ-15 (bypass): أول bundle بلا SPK موقعة — 400 signed spk required", async () => {
  const r = await api("/api/prekeys", { token, body: { signing_pubkey: sg.pub, opks: [{ kid: "opk0000001", spki: (await C.genKeypair()).publicKey }] } });
  assert.equal(r.status, 400, "الرفض المبكر قبل تسجيل أي حالة");
  assert.equal(r.data.error, "signed spk required");
  // لا حالة جزئية: مفتاح التوقيع لم يُسجل للطلب المرفوض — نفس الطلب مع SPK ينجح لاحقًا
});

test("YJ-15 (bypass): أول bundle بـSPK موقعة صحيحة — 200", async () => {
  const sig = await C.signEcdsaRaw(sg.priv, Buffer.from(spk.publicKey, "base64"));
  const r = await api("/api/prekeys", { token, body: { signing_pubkey: sg.pub, spk: { kid: "spk0000001", spki: spk.publicKey, sig }, opks: [{ kid: "opk0000002", spki: (await C.genKeypair()).publicKey }] } });
  assert.equal(r.status, 200, "الرفض كان للحالة الغائبة لا للصحيحة");
  assert.ok(r.data.spk_kid, "SPK مسجلة");
});

test("YJ-15 (bypass): تحديث OPK بلا SPK بعد أول تسجيل — 200 (التصميم محفوظ)", async () => {
  const r = await api("/api/prekeys", { token, body: { opks: [{ kid: "opk0000003", spki: (await C.genKeypair()).publicKey }] } });
  assert.equal(r.status, 200, "تحديثات OPK اللاحقة بلا SPK مقبولة");
  assert.equal(r.data.spk_kid, null);
  const selfState = await api("/api/prekeys/bundle?self=1", { method: "GET", token });
  assert.equal(selfState.status, 200);
  assert.equal(selfState.data.spk_kid, "spk0000001", "الذخيرة سليمة");
});

test("YJ-15 (bypass): SPK بلا توقيع تُرفض حتى بعد أول تسجيل — 400", async () => {
  const r = await api("/api/prekeys", { token, body: { spk: { kid: "spk0000002", spki: (await C.genKeypair()).publicKey, sig: "AAAA" } } });
  assert.equal(r.status, 400, "التوقيع الإلزامي على كل SPK وارد باقٍ");
});
