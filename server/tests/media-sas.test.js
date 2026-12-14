"use strict";
/* ============================================================
   اختبارات F6-ت21: SAS للمكالمات (نمط ZRTP في baresip) —
   اشتقاق حتمي من سر ECDH نفسه، الطرفان الحقيقيان يتفقان على
   الرمز والبصمة، الوسيط الذي يستبدل المفاتيح يُكشف، والبصمة
   المتبادلة عبر الإشارات لا تكشف الرمز ولا السر.
   + تكامل حقيقي: الخادم يمرر البصمة السليمة ويقذف التالفة.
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

const YijCrypto = require("../../app/crypto.js");
const YijMedia = require("../../app/media-e2ee.js");

const b64 = (buf) => Buffer.from(buf).toString("base64");
async function genKeypair() {
  const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"]);
  return {
    privateKey: b64(await crypto.subtle.exportKey("pkcs8", kp.privateKey)),
    publicKey: b64(await crypto.subtle.exportKey("raw", kp.publicKey)),
  };
}

/* ============ 1) الاشتقاق والخصائص الأمنية ============ */
test("حتمية وصيغة: نفس السر → نفس الرمز (6 أرقام) ونفس البصمة (64 hex)", async () => {
  const raw = b64(crypto.getRandomValues(new Uint8Array(32)));
  const a = await YijMedia.deriveSAS(raw);
  const b = await YijMedia.deriveSAS(raw);
  assert.match(a.code, /^\d{6}$/);
  assert.match(a.fp, /^[0-9a-f]{64}$/);
  assert.equal(a.code, b.code, "الاشتقاق حتمي");
  assert.equal(a.fp, b.fp, "البصمة حتمية");
  await assert.rejects(() => YijMedia.deriveSAS(""), (e) => /السر المشترك/.test(e.message));
});

test("طرفان حقيقيان بتبادل ECDH صحيح → نفس الرمز ونفس البصمة", async () => {
  const alice = await genKeypair();
  const bob = await genKeypair();
  const r1 = await YijCrypto.deriveSharedBits(alice.privateKey, bob.publicKey);
  const r2 = await YijCrypto.deriveSharedBits(bob.privateKey, alice.publicKey);
  assert.equal(r1, r2, "سر ECDH متطابق لدى الطرفين");
  const s1 = await YijMedia.deriveSAS(r1);
  const s2 = await YijMedia.deriveSAS(r2);
  assert.equal(s1.code, s2.code, "المقارنة البصرية تنجح لغياب الوسيط");
  assert.equal(s1.fp, s2.fp, "التحقق الآلي عبر الإشارات ينجح");
});

test("وسيط استبدل المفاتيح (سرّان مختلفان) → رمزان مختلفان وبصمتان مختلفتان", async () => {
  // هذا هو جوهر ت21: إن استبدل وسيط مفتاح كل طرف بمفتاحه فلا يستطيع
  // جعل ما يُعرض على الجهازين متطابقًا — الرمز يُشتق محليًا ولا يُرسل
  const raw1 = b64(crypto.getRandomValues(new Uint8Array(32)));
  const raw2 = b64(crypto.getRandomValues(new Uint8Array(32)));
  const s1 = await YijMedia.deriveSAS(raw1);
  const s2 = await YijMedia.deriveSAS(raw2);
  assert.notEqual(s1.code, s2.code, "تصادم داخل 10^6 لمفتاحين عشوائيين مستحيل عمليًا");
  assert.notEqual(s1.fp, s2.fp, "التحقق الآلي يكشف الاستبدال");
});

test("البصمة المتبادلة لا تكشف الرمز: ليست تجزئة الرمز (6 أرقام) بل فوق ناتج HKDF كامل", async () => {
  const raw = b64(crypto.getRandomValues(new Uint8Array(32)));
  const s = await YijMedia.deriveSAS(raw);
  // لو كانت البصمة تجزئة للرمز فقط لكانت قابلة للكسر بتعداد 10^6 محاولات
  const codeHash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s.code));
  const codeHashHex = [...new Uint8Array(codeHash)].map((x) => x.toString(16).padStart(2, "0")).join("");
  assert.notEqual(s.fp, codeHashHex, "البصمة فوق 32 بايت مشتقة — لا تعداد ممكن عليها");
});

/* ============ 2) تكامل: تمرير البصمة عبر قناة الإشارات ============ */
const PORT = 3341;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-sas-test-"));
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

let tCaller = "", tBob = "", tCarol = "", bobId = 0, carolId = 0;

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "sas-secret-123", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
  // مفتاح عام فريد لكل مستخدم — العنوان المشتق منه فريد فلا تعارض تسجيل
  const userPk = () => generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const users = {};
  for (const [k, name] of [["caller", "sas_caller"], ["bob", "sas_bob"], ["carol", "sas_carol"]]) {
    const r = await api("/api/auth/register", { body: { username: name, password: "secret123", publicKey: userPk(), locale: "ar" } });
    assert.equal(r.status, 200, name + " " + JSON.stringify(r.data));
    users[k] = r.data.token;
  }
  tCaller = users.caller; tBob = users.bob; tCarol = users.carol;
  const meBob = await api("/api/auth/me", { method: "GET", token: tBob });
  const meCarol = await api("/api/auth/me", { method: "GET", token: tCarol });
  bobId = meBob.data.user.id; carolId = meCarol.data.user.id;
  // محادثة مشتركة لكل زوج — الخادم يشترط مشاركة محادثة لإشارات المكالمة
  const c1 = await api("/api/conversations", { token: tCaller, body: { type: "group", name: "sas-a", members: ["sas_bob"] } });
  const c2 = await api("/api/conversations", { token: tCaller, body: { type: "group", name: "sas-b", members: ["sas_carol"] } });
  assert.equal(c1.status, 200);
  assert.equal(c2.status, 200);
});

after(async () => {
  if (child) { try { child.kill("SIGTERM"); } catch { /* */ } await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("الخادم يمرر بصمة SAS السليمة ويقذف التالفة ويفسح للعميل القديم بلا sas", async () => {
  const sCaller = await connectSocket(tCaller);
  const sBob = await connectSocket(tBob);
  const sCarol = await connectSocket(tCarol);
  try {
    // 1) بصمة سليمة تمر كما هي
    const VALID = "a".repeat(64);
    const gotBob = new Promise((res) => sBob.once("call:incoming", res));
    sCaller.emit("call:offer", { to: bobId, offer: { type: "offer", sdp: "v=0\r\n" }, video: false, sas: VALID });
    const inc = await Promise.race([gotBob, wait(4000).then(() => null)]);
    assert.ok(inc, "call:incoming وصل");
    assert.equal(inc.sas, VALID, "البصمة السليمة تعبر معتمة كما هي");
    const end1 = new Promise((res) => sBob.once("call:cancelled", res));
    sCaller.emit("call:cancel", { to: bobId });
    await Promise.race([end1, wait(3000).then(() => null)]);

    // 2) بصمة تالفة تُقذف — لا تصل كما هي ولا تُسقط المكالمة
    const gotCarol = new Promise((res) => sCarol.once("call:incoming", res));
    sCaller.emit("call:offer", { to: carolId, offer: { type: "offer", sdp: "v=0\r\n" }, video: false, sas: "ZZZZ-forged-not-hex" });
    const inc2 = await Promise.race([gotCarol, wait(4000).then(() => null)]);
    assert.ok(inc2, "المكالمة نفسها تصل رغم التالفة");
    assert.equal(inc2.sas, undefined, "التالفة تُقذف في الخادم");
    const end2 = new Promise((res) => sCarol.once("call:cancelled", res));
    sCaller.emit("call:cancel", { to: carolId });
    await Promise.race([end2, wait(3000).then(() => null)]);

    // 3) عميل قديم بلا sas: يصل undefined — نافذة توافق كاملة
    const gotBob2 = new Promise((res) => sBob.once("call:incoming", res));
    sCaller.emit("call:offer", { to: bobId, offer: { type: "offer", sdp: "v=0\r\n" }, video: false });
    const inc3 = await Promise.race([gotBob2, wait(4000).then(() => null)]);
    assert.ok(inc3, "الإشارة الثالثة وصلت");
    assert.equal(inc3.sas, undefined, "غياب sas = undefined لا استثناء");
  } finally {
    sCaller.disconnect(); sBob.disconnect(); sCarol.disconnect();
    await wait(200);
  }
});
