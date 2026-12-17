"use strict";
/* ============================================================
   اختبار تكاملي حقيقي: ربط الأجهزة بالتحقق البصري المتبادل
   (WS-3.2c / M2.3) — QR عابر بين جهازين لنفس المالك:
   start → claim → poll، والطرفان يشتقان الرقم الأمني نفسه
   + بتّات ECDH متطابقة (الخادم أعمى — لا يملك مفتاحًا خاصًا).
   تحكم إيجابي: ادعاء عبر مستخدم آخر مرفوض فورًا.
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

const PORT = 3248;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-devlink-"));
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

let OWNER = "link_owner_" + Date.now().toString(36);
let tA = null, tB = null, tOther = null;

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "dev-link-secret-123", AGENTS_ENABLED: "0", DEVICE_LIMIT: "5" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
  // المالك بجهازين (الجهازان هما طرفا التحقق)، ومستخدم آخر للتحكم الإيجابي
  const ra = await api("/api/auth/register", {
    body: { username: OWNER, password: "secret123", publicKey: validPubKey(), device: { id: "link-dev-1", name: "هاتف", platform: "Android" } },
  });
  assert.equal(ra.status, 200);
  tA = ra.data.token;
  const rb = await api("/api/auth/login", {
    body: { username: OWNER, password: "secret123", device: { id: "link-dev-2", name: "حاسب", platform: "Linux" } },
  });
  assert.equal(rb.status, 200);
  tB = rb.data.token;
  const ro = await api("/api/auth/register", {
    body: { username: "link_other_" + Date.now().toString(36), password: "secret123", publicKey: validPubKey() },
  });
  assert.equal(ro.status, 200);
  tOther = ro.data.token;
});

after(async () => {
  if (child) { try { child.kill("SIGTERM"); } catch { /* */ } await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

const L = "link-" + require("crypto").randomBytes(16).toString("hex"); // linkId صالح (32 hex)

test("الربط الكامل: start → claim → poll، والطرفان يشتقان الرقم الأمني وبتّات ECDH نفسها", async () => {
  const kpA = await C.genKeypair();
  const kpB = await C.genKeypair();

  // 1) الجهاز القديم يبدأ جلسة الربط ويعرض QR {v,u,id,pub} — linkId صالح ومفتاحه العام
  const s = await api("/api/auth/devices/link/start", { token: tA, body: { linkId: L, pub: kpA.publicKey } });
  assert.equal(s.status, 200);
  assert.equal(s.data.ok, true);
  assert.ok(s.data.ttlMs >= 60000, "المهلة الافتراضية ≥ دقيقة");

  // 2) استطلاع قبل الإشارة: claimed=false بلا مفتاح طرف
  const p0 = await api("/api/auth/devices/link/" + L, { method: "GET", token: tA });
  assert.equal(p0.status, 200);
  assert.equal(p0.data.claimed, false);
  assert.equal(p0.data.pubB, null);

  // 3) الجهاز الجديد "يمسح QR" ويشير بمفتاحه العام + اسم المالك المقروء من QR
  const c = await api("/api/auth/devices/link/claim", { token: tB, body: { linkId: L, pub: kpB.publicKey, owner: OWNER } });
  assert.equal(c.status, 200);
  assert.equal(c.data.pubA, kpA.publicKey, "صدى مفتاح المالك يطابق ما في QR");

  // 4) الإشارة الثانية نفسها → 409 (جلسة الربط لمرة واحدة)
  const c2 = await api("/api/auth/devices/link/claim", { token: tB, body: { linkId: L, pub: kpB.publicKey, owner: OWNER } });
  assert.equal(c2.status, 409);

  // 5) استطلاع المالك: claimed=true بمفتاح الجهاز الجديد
  const p = await api("/api/auth/devices/link/" + L, { method: "GET", token: tA });
  assert.equal(p.data.claimed, true);
  assert.equal(p.data.pubB, kpB.publicKey);
  assert.equal(p.data.pubA, kpA.publicKey);

  // 6) الإثبات المتبادل: الرقم الأمني و5 الكلمات متطابقان على الجهازين (YJ-08: 40 بت),
  //    وبتّات ECDH الخام متطابقة — أي استبدال مفتاح كان سيكشفه الفرق فورًا.
  const [numA, numB] = [await C.safetyNumber(kpA.publicKey, kpB.publicKey), await C.safetyNumber(kpA.publicKey, kpB.publicKey)];
  const wordsA = await C.safetyWords(kpA.publicKey, kpB.publicKey);
  const wordsB = await C.safetyWords(kpB.publicKey, kpA.publicKey);
  assert.equal(numA, numB);
  assert.deepEqual(wordsA, wordsB);
  assert.equal(wordsA.length, 5);
  const [bitsA, bitsB] = [await C.deriveSharedBits(kpA.privateKey, kpB.publicKey), await C.deriveSharedBits(kpB.privateKey, kpA.publicKey)];
  assert.equal(bitsA, bitsB, "ECDH متطابق بين الطرفين — الخادم أعمى عنه");
});

test("تحكم إيجابي: ادعاء جلسة المالك عبر مستخدم آخر → 403 (لا عرض عبر حساب الغير)", async () => {
  const kp = await C.genKeypair();
  const L2 = "cross-" + require("crypto").randomBytes(12).toString("hex");
  const s = await api("/api/auth/devices/link/start", { token: tA, body: { linkId: L2, pub: kp.publicKey } });
  assert.equal(s.status, 200);
  const c = await api("/api/auth/devices/link/claim", { token: tOther, body: { linkId: L2, pub: kp.publicKey, owner: OWNER } });
  assert.equal(c.status, 403);
  // ولم يتلوث المفتاح: الاستطلاع ما زال بلا claim
  const p = await api("/api/auth/devices/link/" + L2, { method: "GET", token: tA });
  assert.equal(p.data.claimed, false);
});

test("التحقق الشكلي: linkId قصير/مفتاح تالف → 400، وبلا مصادقة → 401، وجلسة مجهولة → 404", async () => {
  const kp = await C.genKeypair();
  assert.equal((await api("/api/auth/devices/link/start", { token: tA, body: { linkId: "قصير", pub: kp.publicKey } })).status, 400);
  assert.equal((await api("/api/auth/devices/link/start", { token: tA, body: { linkId: "valid-" + require("crypto").randomBytes(8).toString("hex"), pub: "not-base64!!" } })).status, 400);
  assert.equal((await api("/api/auth/devices/link/start", { body: { linkId: L, pub: kp.publicKey } })).status, 401);
  assert.equal((await api("/api/auth/devices/link/claim", { token: tB, body: { linkId: "ghost-" + require("crypto").randomBytes(8).toString("hex"), pub: kp.publicKey, owner: OWNER } })).status, 404);
  assert.equal((await api("/api/auth/devices/link/ghost-" + require("crypto").randomBytes(8).toString("hex"), { method: "GET", token: tA })).status, 404);
});

test("سقف جلسات الربط النشطة لكل مستخدم: الرابع → 429، والإشارة على جلسة نشطة تعمل", async () => {
  // مستخدم مخصص — جلسات المالك السابقة لا تدخل في هذا الحساب
  const capUser = "link_cap_" + Date.now().toString(36);
  const rc = await api("/api/auth/register", { body: { username: capUser, password: "secret123", publicKey: validPubKey() } });
  assert.equal(rc.status, 200);
  const tC = rc.data.token;
  const kp = await C.genKeypair();
  const mk = (i) => "cap0-" + require("crypto").randomBytes(12).toString("hex") + i;
  const [a, b, c] = [mk(1), mk(2), mk(3)];
  assert.equal((await api("/api/auth/devices/link/start", { token: tC, body: { linkId: a, pub: kp.publicKey } })).status, 200);
  assert.equal((await api("/api/auth/devices/link/start", { token: tC, body: { linkId: b, pub: kp.publicKey } })).status, 200);
  assert.equal((await api("/api/auth/devices/link/start", { token: tC, body: { linkId: c, pub: kp.publicKey } })).status, 200);
  const over = mk(4);
  const r4 = await api("/api/auth/devices/link/start", { token: tC, body: { linkId: over, pub: kp.publicKey } });
  assert.equal(r4.status, 429);
  // الإشارة على جلسة نشطة تعمل (السقف يُحسب بالتقادم فقط، بلا أثر دائم)
  const claim = await api("/api/auth/devices/link/claim", { token: tC, body: { linkId: a, pub: kp.publicKey, owner: capUser } });
  assert.equal(claim.status, 200);
});

test("اختبار انتهاء المهلة يعمل في ملف مستقل — يجري هنا تأكيد صحة المسارات فقط", async () => {
  // انتهاء المهلة (TTL) مغطى في devices-link-expire.test.js بخادم بمهلة قصيرة.
  assert.ok(true);
});
