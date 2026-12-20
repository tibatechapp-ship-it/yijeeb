"use strict";
/* ============================================================
   KWAEN-4 W4 (YJ4-004/005): حراس العضوية والانتماء في مقابس التعديل/
   الحذف/القراءة — كانت الثغرات مثبتة حيًا على main@424efae:
   - من غادر مجموعة كان يستطيع تعديل/حذف رسائله فيها والبث يصل لأعضائها.
   - read بمعرف رسالة من محادثة أخرى ضمن السقف كان يرفع last_read_id مزيفًا.
   اختبار تكاملي على خادم حي — يفشل على الكود القديم وينجح على الجديد.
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

const PORT = 3398;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-w4-socket-guards-"));
const SERVER = path.join(__dirname, "..", "server.js");
let child = null;
let logs = "";
let childExitMsg = null; // يمنع التكلم مع خادم يتيمة على نفس المنفذ

function wait(ms) { return new Promise((r) => setTimeout(r, ms)); }
async function waitHealth() {
  for (let i = 0; i < 80; i++) {
    if (childExitMsg) throw new Error("server child died: " + childExitMsg);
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
async function sendMsg(sock, conversationId, localId) {
  // العقد السلكي: الحقل localId (camelCase) — بلا ack خلال 5 ثوانٍ نعتبر الإرسال فاشلًا
  return new Promise((res) => {
    const t = setTimeout(() => res(null), 5000);
    sock.once("message:ack", (a) => { clearTimeout(t); res(a); });
    sock.emit("message", {
      conversationId,
      ciphertext: "btoa".repeat(20),
      iv: "YWFhYWFhYWFhYWFhYWFhYQ==",
      type: "text",
      localId,
    });
  });
}
async function joinRoom(sock, conversationId) {
  // عقد الخادم: join بلا ack — ينضم صامتًا إن كان عضوًا. ننتظر قليلًا ثم نتحقق
  // ضمنيًا عبر ضابط البث في الاختبارات (قراءة سليمة تصل = الغرفة حية للطرفين).
  sock.emit("join", { conversationId });
  await wait(400);
  return true;
}

let A = null, B = null, Cc = null, D = null;
let g1 = null, g2 = null; // g1: محادثة رسالة أجنبية المصدر؛ g2: محادثة القراءة
let mForeign = null; // رسالة في g1 (معرف أجنبي بالنسبة لـg2)
let mG2 = [];        // رسائل g2

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "w4-socket-secret", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.on("exit", (c, sig) => { childExitMsg = "exit " + c + " " + sig; });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();

  const mk = async (name) => {
    const r = await api("/api/auth/register", { body: { username: name, password: "Passw0rd!w4sock", publicKey: genPubB64() } });
    assert.equal(r.status, 200, JSON.stringify(r.data));
    return { token: r.data.access_token ?? r.data.token, id: r.data.user.id, username: name };
  };
  A = await mk("wa" + randomBytes(3).toString("hex"));
  B = await mk("wb" + randomBytes(3).toString("hex"));
  Cc = await mk("wc" + randomBytes(3).toString("hex"));
  D = await mk("wd" + randomBytes(3).toString("hex"));

  // g1: C عضو وحده — تُنشأ أولًا ليعطي رسالتها معرفًا أقل من رسائل g2
  const c1 = await api("/api/conversations", { token: Cc.token, body: { type: "group", members: [] } });
  assert.equal(c1.status, 200, JSON.stringify(c1.data));
  g1 = c1.data.conversation || c1.data;

  // g2: C + D
  const c2 = await api("/api/conversations", { token: Cc.token, body: { type: "group", members: [D.username] } });
  assert.equal(c2.status, 200, JSON.stringify(c2.data));
  g2 = c2.data.conversation || c2.data;

  // المجموعات الجديدة current_key_version = 1 — الحمولة بلا key_version تمر
  const sC = await connectSocket(Cc.token);
  const ack1 = await sendMsg(sC, g1.id, "w4-foreign-1");
  assert.ok(ack1 && ack1.id, "رسالة g1 أُرسلت ومعرفها عاد");
  mForeign = ack1.id;
  const ack2 = await sendMsg(sC, g2.id, "w4-g2-1");
  const ack3 = await sendMsg(sC, g2.id, "w4-g2-2");
  const ack4 = await sendMsg(sC, g2.id, "w4-g2-3");
  assert.ok(ack2 && ack3 && ack4, "رسائل g2 الثلاث أُرسلت ومعرفاتها عادت");
  mG2 = [ack2.id, ack3.id, ack4.id];
  sC.disconnect();
  assert.ok(mForeign < Math.max(...mG2), "المعرف الأجنبي ضمن سقف g2 — شرط إثبات العيب الأصلي");
});

after(async () => {
  if (child) { child.kill("SIGKILL"); await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("W4 (YJ4-004): من غادر المجموعة لا يعدّل رسالته فيها — رفض not_member وبلا بث", async () => {
  const sB = await connectSocket(B.token);
  // هذه المحادثة: مجموعة A مع B — A يرسل ثم يغادر ثم يحاول التعديل
  const convR = await api("/api/conversations", { token: A.token, body: { type: "group", members: [B.username] } });
  const conv = convR.data.conversation || convR.data;
  await joinRoom(sB, conv.id);

  const sA = await connectSocket(A.token);
  await joinRoom(sA, conv.id);
  const ack = await sendMsg(sA, conv.id, "w4-leave-edit");
  assert.ok(ack && ack.id, "رسالة A أُرسلت ومعرفها عاد عبر ack");
  const messageId = ack.id;

  // ضابط غرفة حي قبل المغادرة: قراءة B السليمة تصل إلى A داخل الغرفة —
  // يثبت أن كليهما في الغرفة فصمت بث message:edited لاحقًا دليل حقيقي لا فراغ
  const roomAlive = await new Promise((res) => {
    const t = setTimeout(() => res(false), 1500);
    sA.once("read", () => { clearTimeout(t); res(true); });
    sB.emit("read", { conversationId: conv.id, messageId });
  });
  assert.ok(roomAlive, "غرفة المحادثة حية قبل المغادرة (ضابط البث)");

  const lv = await api("/api/conversations/" + conv.id + "/leave", { method: "POST", token: A.token });
  assert.equal(lv.status, 200, "مغادرة المالك مع وارث تنجح: " + JSON.stringify(lv.data));

  const seenB = [];
  sB.on("message:edited", (e) => seenB.push(e));
  const rejected = await new Promise((res) => {
    const t = setTimeout(() => res(null), 1500);
    sA.once("message:rejected", (e) => { clearTimeout(t); res(e); });
    sA.emit("message:edit", { messageId, ciphertext: "Y2hhbmdlZA==", iv: "YWFhYWFhYWFhYWFhYWFhYQ==" });
  });
  assert.ok(rejected, "يجب أن يصل رفض صريح إلى A بعد مغادرته");
  assert.equal(rejected.reason, "not_member", "سبب الرفض: فقدان العضوية");
  await wait(400);
  assert.equal(seenB.length, 0, "لا بث message:edited لأعضاء المحادثة بعد المغادرة");

  sA.disconnect(); sB.disconnect();
});

test("W4 (YJ4-004): من غادر المجموعة لا يحذف رسالته فيها — رفض not_member وبلا بث", async () => {
  const convR = await api("/api/conversations", { token: A.token, body: { type: "group", members: [B.username] } });
  const conv = convR.data.conversation || convR.data;
  const sB = await connectSocket(B.token);
  await joinRoom(sB, conv.id);
  const sA = await connectSocket(A.token);
  await joinRoom(sA, conv.id);
  const ack = await sendMsg(sA, conv.id, "w4-leave-del");
  assert.ok(ack && ack.id, "رسالة A أُرسلت ومعرفها عاد");
  const messageId = ack.id;
  // ضابط الغرفة نفسه قبل المغادرة
  const roomAlive = await new Promise((res) => {
    const t = setTimeout(() => res(false), 1500);
    sA.once("read", () => { clearTimeout(t); res(true); });
    sB.emit("read", { conversationId: conv.id, messageId });
  });
  assert.ok(roomAlive, "غرفة المحادثة حية قبل المغادرة");
  const lv = await api("/api/conversations/" + conv.id + "/leave", { method: "POST", token: A.token });
  assert.equal(lv.status, 200, "مغادرة المالك تنجح");

  const seenB = [];
  sB.on("message:deleted", (e) => seenB.push(e));
  const rejected = await new Promise((res) => {
    const t = setTimeout(() => res(null), 1500);
    sA.once("message:rejected", (e) => { clearTimeout(t); res(e); });
    sA.emit("message:delete", { messageId });
  });
  assert.ok(rejected, "رفض صريح للحذف بعد المغادرة");
  assert.equal(rejected.reason, "not_member");
  await wait(400);
  assert.equal(seenB.length, 0, "لا بث message:deleted — الرسالة باقية لأعضائها");
  sA.disconnect(); sB.disconnect();
});

test("W4 (YJ4-005): read بمعرف رسالة من محادثة أخرى يُتجاهل — والقراءة السليمة تعمل", async () => {
  const sD = await connectSocket(D.token);
  await joinRoom(sD, g2.id);
  const sC = await connectSocket(Cc.token);

  const seenD = [];
  sD.on("read", (e) => seenD.push(e));

  // 1) معرف أجنبي (رسالة g1) ضمن سقف g2 → يُتجاهل تمامًا
  sC.emit("read", { conversationId: g2.id, messageId: mForeign });
  await wait(700);
  assert.equal(seenD.length, 0, "لا بث قراءة بمعرف أجنبي — الانتماء مفحوص");

  // 2) المعرف 0 = تصفير مقبول (دلالة قائمة تُحفظ)
  sC.emit("read", { conversationId: g2.id, messageId: 0 });
  await wait(300);
  assert.ok(seenD.some((e) => e.messageId === 0), "التصفير يبقى مسموحًا");

  // 3) قراءة سليمة بمعرف من g2 نفسها → البث يعمل (الحارس لا يعطّل المسار الشرعي)
  sC.emit("read", { conversationId: g2.id, messageId: mG2[2] });
  await wait(700);
  const valid = seenD.find((e) => e.messageId === mG2[2]);
  assert.ok(valid, "القراءة السليمة تُبث كالعادة");
  assert.equal(valid.conversationId, g2.id);

  sC.disconnect(); sD.disconnect();
});
