"use strict";
/* ============================================================
   جولة مراجعة 2026-12-16 (ب) — المسارات المكشوفة بتحكم إيجابي لا انتظار أعمى:
   1) الصوتية: File يمر عبر arrayBuffer() قبل encryptFile — وتحكم معكوس:
      تمرير File مباشرة لـ subtle.encrypt يرمي فعلًا (العيب القديم مثبت).
   2) الترتيب: التاريخ بترتيب id حصرًا — الطوابع المضببة (±5 أيام) لا تعيد
      ترتيب الصفحات ولا تُفوّتها، والمؤشر before يعمل على المعرف نفسه.
   3) العضو المُزال: مقبسه يخرج من غرفة المحادثة فورًا (typing/group-key:updated
      لا تصل بعد الإزالة) ويصله member:removed شخصيًا — تحكمان متقابلان.
   4) مفاتيح المجموعات: إصدارات append-only — تدويران متتاليان يحفظان النسختين
      لكل عضو، جلب الإصدارات لصاحبه حصرًا، العلاج الحي يُسجل إصدارًا،
      ومغادرة العضوية تمحي ملفوفات المُزال من الإصدارات (تقليل الاحتفاظ).
   5) senderId مُصادَق على الطريق: ادعاء العميل (senderId في الحمولة الواردة)
      له تأثير صفري — المستقبل يرى هوية الجلسة من الخادم حصرًا.
   ============================================================ */
const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { spawn } = require("child_process");
const { io } = require("socket.io-client");

// ===== 1) وحدة: مسار الصوتية على crypto.subtle الحقيقي =====
const C = require("../../app/crypto.js");

describe("الصوتية المكسورة — إصلاح سطر واحد (وحدة)", () => {
  test("File عبر arrayBuffer ثم encryptFile ← decryptFile — الأصل سليم", async () => {
    const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
    const bytes = crypto.randomBytes(3000); // حجم صوتي واقعي
    const file = new File([bytes], "voice.webm", { type: "audio/webm" });
    // المسار المُصلَح في sendFile — arrayBuffer دائمًا بغض النظر عن النوع
    const buf = await file.arrayBuffer();
    assert.ok(buf instanceof ArrayBuffer);
    const { ciphertext, iv } = await C.encryptFile(key, buf);
    const pt = await C.decryptFile(key, ciphertext, iv);
    assert.deepEqual(new Uint8Array(pt), new Uint8Array(bytes));
  });
  test("تحكم معكوس: تمرير File مباشرة لـ subtle.encrypt يرمي — العيب القديم مثبت", async () => {
    const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
    const file = new File([crypto.randomBytes(16)], "v.webm", { type: "audio/webm" });
    await assert.rejects(
      () => crypto.subtle.encrypt({ name: "AES-GCM", iv: crypto.getRandomValues(new Uint8Array(12)) }, key, file),
      (e) => e instanceof TypeError
    );
  });
});

// ===== 2) تكامل خادم حي =====
const PORT = 3231;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-reviewb-"));
let child = null;
let logs = "";

function wait(ms) { return new Promise((r) => setTimeout(r, ms)); }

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

const { generateKeyPairSync } = require("crypto");
// مفتاح عام حقيقي مميز لكل مستخدم — العنوان مشتق من المفتاح فالمكرر يُرفض 409
function genPubB64() {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const der = publicKey.export({ type: "spki", format: "der" });
  return der.subarray(der.length - 65).toString("base64"); // 04||X||Y
}

const A = { u: "ra" + crypto.randomBytes(3).toString("hex"), p: "Passw0rd!x1" };
const B = { u: "rb" + crypto.randomBytes(3).toString("hex"), p: "Passw0rd!x2" };
const Cc = { u: "rc" + crypto.randomBytes(3).toString("hex"), p: "Passw0rd!x3" };
const D = { u: "rd" + crypto.randomBytes(3).toString("hex"), p: "Passw0rd!x4" };
const E = { u: "re" + crypto.randomBytes(3).toString("hex"), p: "Passw0rd!x5" };
let gid = 0;

before(async () => {
  child = spawn(process.execPath, [path.join(__dirname, "..", "server.js")], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "x".repeat(32), PUSH_BATCH_MS: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + "/health"); if (r.ok) break; } catch { /* */ }
    await wait(100);
  }
  const ra = await api("/api/auth/register", { body: { username: A.u, password: A.p, publicKey: genPubB64() } });
  const rb = await api("/api/auth/register", { body: { username: B.u, password: B.p, publicKey: genPubB64() } });
  const rc = await api("/api/auth/register", { body: { username: Cc.u, password: Cc.p, publicKey: genPubB64() } });
  const rd = await api("/api/auth/register", { body: { username: D.u, password: D.p, publicKey: genPubB64() } });
  const re = await api("/api/auth/register", { body: { username: E.u, password: E.p, publicKey: genPubB64() } });
  for (const [x, r] of [[A, ra], [B, rb], [Cc, rc], [D, rd], [E, re]]) {
    assert.equal(r.status, 200, "تسجيل " + x.u);
    x.id = r.data.user.id; x.token = r.data.token;
  }
  const conv = await api("/api/conversations", { token: A.token, body: { type: "group", name: "فريق", members: [B.u, Cc.u] } });
  assert.equal(conv.status, 200, "إنشاء المجموعة");
  gid = conv.data.id;
});

after(() => { try { child && child.kill(); } catch { /* */ } });

describe("الترتيب والترقيم — ORDER BY id حصرًا", () => {
  test("الطابع المضبب المقلوب لا يعيد ترتيب الصفحة: الأحدث معرفًا أولًا", async () => {
    const now = Date.now();
    const s = await connectSocket(B.token);
    const acked = new Promise((res) => s.on("message:ack", res));
    s.emit("message", { conversationId: gid, ciphertext: "bTE=", iv: "aXY=", type: "text", ts: now + 5 * 86400000, key_version: 1, localId: "ord1" });
    const a1 = await acked;
    const acked2 = new Promise((res) => s.on("message:ack", res));
    s.emit("message", { conversationId: gid, ciphertext: "bTI=", iv: "aXY=", type: "text", ts: now, key_version: 1, localId: "ord2" });
    const a2 = await acked2;
    s.disconnect();
    assert.ok(a1.id < a2.id, "الأطابع المضببة لا تغير تسلسل المعرفات: " + a1.id + "," + a2.id);
    const hist = await api(`/api/conversations/${gid}/messages`, { method: "GET", token: A.token });
    const ids = hist.data.messages.map((m) => m.id);
    const i1 = ids.indexOf(a1.id), i2 = ids.indexOf(a2.id);
    assert.ok(i2 >= 0 && i1 >= 0, "الرسالتان في التاريخ");
    // الاستجابة زمنية تصاعدية (الأقدم معرفًا أولًا) — الطابع المضبب المقلوب
    // كان يقلب الترتيب فيصدر الأحدث معرفًا أولًا؛ الآن الترتيب بid حصرًا
    assert.ok(i1 < i2, "الترتيب بid حصرًا — الطابع المضبب المقلوب لا يعيد الترتيب");
  });
  test("المؤشر before يجلب ما قبله بترتيب id — بلا فوته ولا تكرار", async () => {
    const hist = await api(`/api/conversations/${gid}/messages`, { method: "GET", token: A.token });
    const ids = hist.data.messages.map((m) => m.id);
    assert.ok(ids.length >= 2);
    const page2 = await api(`/api/conversations/${gid}/messages?before=${ids[0]}`, { method: "GET", token: A.token });
    for (const m of page2.data.messages) assert.ok(m.id < ids[0], "كل صفحة قبل المؤشر أصغر معرفًا");
    const seen = new Set([...ids, ...page2.data.messages.map((m) => m.id)]);
    assert.equal(seen.size, ids.length + page2.data.messages.length, "بلا تكرار بين الصفحتين");
  });
});

describe("senderId مُصادَق على الطريق — ادعاء العميل صفري الأثر", () => {
  test("المستقبل يرى هوية الجلسة لا ادعاء الحمولة الواردة", async () => {
    const sB = await connectSocket(B.token);
    const sC = await connectSocket(Cc.token);
    const got = new Promise((res) => sC.on("message", res));
    sB.emit("message", { conversationId: gid, ciphertext: "c3Bvb2Y=", iv: "aXY=", type: "text", ts: Date.now(), key_version: 1, senderId: 999999 });
    const wire = await got;
    assert.equal(wire.senderId, B.id, "senderId = هوية الجلسة (B) لا ادعاء العميل 999999");
    assert.notEqual(wire.senderId, 999999);
    const echo = new Promise((res) => sB.on("message", res));
    sB.emit("message", { conversationId: gid, ciphertext: "ZWNobw==", iv: "aXY=", type: "text", ts: Date.now(), key_version: 1 });
    const mine = await echo;
    assert.equal(mine.senderId, B.id, "صدى المرسل يحمل هويته المُصادقة");
    assert.equal(mine.mine, true);
    sB.disconnect(); sC.disconnect();
  });
});

describe("العضو المُزال — خروج الغرفة فورًا بتحكمين متقابلين", () => {
  test("قبل الإزالة: typing تصله (تحكم إيجابي للعضوية)", async () => {
    Cc.socket = await connectSocket(Cc.token);
    B.socket = await connectSocket(B.token);
    const got = new Promise((res) => Cc.socket.on("typing", res));
    B.socket.emit("typing", { conversationId: gid, isTyping: true });
    const ev = await got;
    assert.equal(ev.userId, B.id);
  });
  test("بعد الإزالة: typing وgroup-key:updated لا تصله، وmember:removed تصله شخصيًا", async () => {
    const removed = new Promise((res) => Cc.socket.on("member:removed", res));
    const rm = await api(`/api/conversations/${gid}/members/${Cc.id}`, { method: "DELETE", token: A.token });
    assert.equal(rm.status, 200);
    const ev = await removed;
    assert.equal(ev.userId, Cc.id, "الإزالة تصل المُزال شخصيًا رغم خروجه من الغرفة");
    // typing بعدها لا تصل — كان يبقى مستقبِلًا أحداث الغرفة قبل الإصلاح
    let typed = false;
    Cc.socket.on("typing", () => { typed = true; });
    B.socket.emit("typing", { conversationId: gid, isTyping: true });
    await wait(700);
    assert.equal(typed, false, "أحداث الغرفة لا تصل المُزال بعد خروجه الفوري");
    // تدوير المفاتيح بعدها لا يصله أيضًا (كان يصله عبر غرفة conv قبل الإصلاح)
    let keyEv = false;
    Cc.socket.on("group-key:updated", () => { keyEv = true; });
    const gotB = new Promise((res) => B.socket.on("group-key:updated", res));
    const entries = [A.id, B.id].map((uid) => ({ userId: uid, wrapped_key: "d3Yy", iv: "aXY=" }));
    const bulk = await api(`/api/conversations/${gid}/group-key/bulk`, { token: A.token, body: { entries, key_version: 2 } });
    assert.equal(bulk.status, 200, "التدوير v2");
    await gotB;
    await wait(500);
    assert.equal(keyEv, false, "أحداث المفاتيح لا تصل المُزال");
    Cc.socket.disconnect(); B.socket.disconnect();
  });
});

describe("مفاتيح المجموعات — إصدارات append-only وكاش بالإصدار", () => {
  test("تدوير v3 بعد v2: النسختان محفوظتان لكل عضو — لا upsert يطمس", async () => {
    const entries = [A.id, B.id].map((uid) => ({ userId: uid, wrapped_key: "d3Yz" + uid, iv: "aXY=" }));
    const bulk = await api(`/api/conversations/${gid}/group-key/bulk`, { token: A.token, body: { entries, key_version: 3 } });
    assert.equal(bulk.status, 200, "التدوير v3");
    const st = await api(`/api/conversations/${gid}/key-state`, { method: "GET", token: A.token });
    assert.equal(st.data.current, 3);
    // من غاب عن التدويرين يجلب النسختين — append-only حقيقي
    const v = await api(`/api/conversations/${gid}/group-key/versions?since=1`, { method: "GET", token: B.token });
    assert.equal(v.status, 200);
    const versions = v.data.versions.map((x) => x.keyVersion);
    assert.deepEqual(versions, [2, 3], "v2 وv3 كلتاهما متاحتان لمن فاتته الجلبتان");
    for (const x of v.data.versions) {
      assert.ok(typeof x.owner_public_key === "string" && x.owner_public_key.length > 40, "مفتاح المغلِّف (لقطة وقت اللف) مرفق");
      assert.ok(x.wrapped_key && x.iv);
    }
    const v2only = await api(`/api/conversations/${gid}/group-key/versions?since=2`, { method: "GET", token: B.token });
    assert.deepEqual(v2only.data.versions.map((x) => x.keyVersion), [3], "المؤشر since يعمل");
    assert.equal(v2only.data.current, 3);
  });
  test("الإصدارات لصاحبها حصرًا: غير العضو 403، وكل نسخة من ملفوفات صاحبها", async () => {
    const out = await api(`/api/conversations/${gid}/group-key/versions`, { method: "GET", token: D.token });
    assert.equal(out.status, 403, "غير العضو مرفوض");
    // v2 لُفّت للجميع بنسخة موحدة (اختبار الإزالة) وv3 بمعرف المميز — نسخ A معروفة حصرًا
    const v = await api(`/api/conversations/${gid}/group-key/versions`, { method: "GET", token: A.token });
    const allowedA = new Set(["d3Yy", "d3Yz" + A.id]);
    for (const x of v.data.versions) assert.ok(allowedA.has(x.wrapped_key), "ملفوفات A فقط: " + x.wrapped_key);
    const vb = await api(`/api/conversations/${gid}/group-key/versions`, { method: "GET", token: B.token });
    const allowedB = new Set(["d3Yy", "d3Yz" + B.id]);
    for (const x of vb.data.versions) assert.ok(allowedB.has(x.wrapped_key), "ملفوفات B فقط: " + x.wrapped_key);
  });
  test("العلاج الحي (for-member) يُسجل إصدارًا append-only للعضو الجديد", async () => {
    const add = await api(`/api/conversations/${gid}/members`, { token: A.token, body: { username: E.u } });
    assert.equal(add.status, 200, "إضافة E للمجموعة");
    const w = await api(`/api/conversations/${gid}/group-key/for-member`, { token: A.token, body: { userId: E.id, wrapped_key: "dHJlYXQ=", iv: "aXY=" } });
    assert.equal(w.status, 200, "علاج حي بالإصدار الحالي");
    const v = await api(`/api/conversations/${gid}/group-key/versions?since=0`, { method: "GET", token: E.token });
    assert.deepEqual(v.data.versions.map((x) => x.keyVersion), [3], "العلاج مُوثق كإصدار لصاحبه");
  });
  test("إزالة العضوية تمحي ملفوفاته من الإصدارات (تقليل الاحتفاظ)", async () => {
    // E عضو بملفوف v3 موثق — نتحقق من الصفوف مباشرة ثم نمحوه بالإزالة
    const { DatabaseSync } = require("node:sqlite");
    const dbf = new DatabaseSync(path.join(TMP, "yijeeb.db"), { readOnly: true });
    const before = dbf.prepare("SELECT COUNT(*) AS c FROM group_key_versions WHERE user_id = ?").get(E.id).c;
    dbf.close();
    assert.equal(before, 1, "صف العلاج موجود قبل الإزالة");
    const rm = await api(`/api/conversations/${gid}/members/${E.id}`, { method: "DELETE", token: A.token });
    assert.equal(rm.status, 200);
    const dbf2 = new DatabaseSync(path.join(TMP, "yijeeb.db"), { readOnly: true });
    const after = dbf2.prepare("SELECT COUNT(*) AS c FROM group_key_versions WHERE user_id = ?").get(E.id).c;
    dbf2.close();
    assert.equal(after, 0, "ملفوفات المُزال ممحوة من جدول الإصدارات");
  });
});
