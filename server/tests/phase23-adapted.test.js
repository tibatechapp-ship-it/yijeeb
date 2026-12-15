// المرحلة 2+3 (تقييم الحزمة المرفوعة) — اختبارات مكيَّفة على حالة يجيب الحالية.
// تغطي المتبقي الصحيح فعلًا (ما لم يكن منفَّذًا أصلًا بجولة TYB/F4/WS):
// ترحيل v4 (uploader_id nullable)، سقف TTL، حصة التخزين 413، كنس الإقلاع واليتامى،
// هرمية الأدوار وحماية المالك، المغادرة بنقل الملكية وحذف آخر عضو، for-member علاج حي،
// Glare المكالمات، إعادة التفاوض المحروسة، بث تغيّر المفت العام، ومعرف الطلب.
const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs"), os = require("node:os"), path = require("node:path");
const net = require("node:net"), crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");
const { io } = require("socket.io-client");
globalThis.window = globalThis;
require("../../app/crypto.js");
const YijCrypto = globalThis.YijCrypto;

const SERVER_DIR = path.join(__dirname, "..");
let proc, base, dataDir, dbPath, upDir, port;
let A, B, C, sa, sb, sc, dmId, gid;
const sockets = [];

const freePort = () => new Promise((res) => {
  const s = net.createServer();
  s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => res(p)); });
});
async function api(p, { method = "GET", body, token, raw } = {}) {
  const r = await fetch(base + p, {
    method,
    headers: { ...(raw ? {} : { "Content-Type": "application/json" }), ...(token ? { Authorization: "Bearer " + token } : {}) },
    body: raw ? raw : (body ? JSON.stringify(body) : undefined),
  });
  let data = {}; try { data = await r.json(); } catch {}
  return { status: r.status, data, headers: r.headers };
}
function sock(token) {
  const s = io(base, { auth: { token }, transports: ["websocket"], forceNew: true, reconnection: false });
  sockets.push(s); return s;
}
const waitEvent = (s, ev, ms = 6000) => new Promise((res, rej) => {
  const t = setTimeout(() => rej(new Error("timeout: " + ev)), ms);
  s.once(ev, (d) => { clearTimeout(t); res(d); });
});
const noEvent = (s, ev, ms = 400) => new Promise((res, rej) => {
  const h = () => { clearTimeout(t); rej(new Error("unexpected " + ev)); };
  const t = setTimeout(() => { s.off(ev, h); res(); }, ms);
  s.once(ev, h);
});
async function register(username) {
  const kp = await YijCrypto.genKeypair();
  const { status, data } = await api("/api/auth/register", {
    method: "POST", body: { username, password: "pass123456", publicKey: kp.publicKey, locale: "ar" },
  });
  assert.equal(status, 200);
  return { kp, token: data.token, user: data.user };
}
async function startServer() {
  proc = spawn(process.execPath, ["server.js"], {
    cwd: SERVER_DIR, stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, PORT: String(port), DATA_DIR: dataDir, NODE_ENV: "test",
      JWT_SECRET: "phase23-secret", STATS_KEY: "k",
      SWEEP_MS: "300", ORPHAN_GRACE_MS: "600", STORAGE_QUOTA_MB: "1" },
  });
  proc.stderr.on("data", (d) => process.stderr.write("[srv] " + d));
  for (let i = 0; i < 150; i++) {
    try { if ((await fetch(base + "/health")).ok) return; } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("server not ready");
}
async function stopServer() {
  if (!proc || proc.exitCode !== null) return;
  const exited = new Promise((r) => proc.once("exit", (c) => r(c)));
  proc.kill("SIGTERM");
  const code = await Promise.race([exited, new Promise((r) => setTimeout(() => r("timeout"), 9000))]);
  assert.equal(code, 0, "إيقاف رشيق");
}
async function upload(token, cid, bytes) {
  const r = await fetch(base + `/api/attachments?conversationId=${cid}`, {
    method: "POST",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/octet-stream" },
    body: bytes,
  });
  let d = {}; try { d = await r.json(); } catch {}
  return { status: r.status, data: d };
}

before(async () => {
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-p23-"));
  dbPath = path.join(dataDir, "yijeeb.db");
  upDir = path.join(dataDir, "uploads");
  // بذرة مخطط قديم حقيقي (uploader_id NOT NULL + ON DELETE SET NULL — تناقض v4 المُصلَح)
  const seed = new DatabaseSync(dbPath);
  seed.exec(`
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL COLLATE NOCASE, email TEXT UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL, public_key TEXT, locale TEXT DEFAULT 'ar', created_at INTEGER NOT NULL);
CREATE TABLE conversations (id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL CHECK(type IN ('dm','group','channel')), name TEXT, description TEXT, owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL, current_key_version INTEGER DEFAULT 1, created_at INTEGER NOT NULL);
CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE, sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE SET NULL, type TEXT DEFAULT 'text', ciphertext TEXT NOT NULL, iv TEXT NOT NULL, ephemeral_ttl INTEGER DEFAULT 0, time INTEGER NOT NULL, key_version INTEGER DEFAULT 1, attachment_id TEXT, deleted INTEGER DEFAULT 0, edited_at INTEGER);
CREATE TABLE attachments (id TEXT PRIMARY KEY, conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE, uploader_id INTEGER NOT NULL REFERENCES users(id) ON DELETE SET NULL, size_bytes INTEGER NOT NULL, created_at INTEGER NOT NULL);
INSERT INTO users (username, password_hash, public_key, created_at) VALUES ('seeded','x','k',1);
INSERT INTO conversations (type, owner_id, created_at) VALUES ('group',1,1);
INSERT INTO messages (conversation_id, sender_id, ciphertext, iv, time) VALUES (1,1,'c2VlZA==','aXY=',1);
INSERT INTO attachments (id, conversation_id, uploader_id, size_bytes, created_at) VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1, 1, 7, 1);
`);
  seed.close();
  port = await freePort();
  base = `http://127.0.0.1:${port}`;
  await startServer();
});
after(async () => {
  for (const s of sockets) s.close();
  await stopServer();
  fs.rmSync(dataDir, { recursive: true, force: true });
});

test("الترحيل v4: uploader_id أصبح nullable والبيانات القديمة سليمة والفهرس الجزئي موجود", () => {
  const db = new DatabaseSync(dbPath);
  const ai = db.prepare("PRAGMA table_info(attachments)").all().find((c) => c.name === "uploader_id");
  assert.equal(ai.notnull, 0, "NOT NULL أُسقط");
  const sql = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='attachments'").get().sql;
  assert.ok(!sql.includes("uploader_id INTEGER NOT NULL REFERENCES users(id) ON DELETE SET NULL"), "التناقض البنيوي زال");
  assert.equal(db.prepare("SELECT COUNT(*) c FROM messages WHERE conversation_id = 1").get().c, 1, "رسالة البذرة باقية");
  assert.ok(db.prepare("SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_msg_eph'").get(), "فهرس الكنس الجزئي");
  db.close();
});

test("تجهيز: تسجيل + DM + سوكيتات + معرف الطلب في الترويسات", async () => {
  A = await register("alice"); B = await register("bob"); C = await register("carol");
  dmId = (await api("/api/conversations", { method: "POST", token: A.token, body: { type: "dm", members: ["bob"] } })).data.id;
  sa = sock(A.token); sb = sock(B.token); sc = sock(C.token);
  await Promise.all([waitEvent(sa, "connect"), waitEvent(sb, "connect"), waitEvent(sc, "connect")]);
  sa.emit("join", { conversationId: dmId }); sb.emit("join", { conversationId: dmId });
  const r = await api("/api/conversations", { token: A.token });
  assert.ok(r.headers.get("x-request-id"), "ترويسة معرف الطلب");
});

test("سقف TTL: زوالية 10 سنوات تُقص إلى 7 أيام عند الحفظ", async () => {
  const got = waitEvent(sb, "message");
  sa.emit("message", { conversationId: dmId, ciphertext: "dHV0bA==", iv: "aXY=", type: "text", ephemeral_ttl: 100000000, key_version: 1 });
  const m = await got;
  assert.equal(m.ephemeral_ttl, 7 * 24 * 3600, "السقف 604800 ثانية");
});

test("الحصة: 413 عند التجاوز، والمرفق اليتيم يُكنس بعد المهلة", { timeout: 20000 }, async () => {
  const big = Buffer.alloc(700 * 1024, 7);
  const u1 = await upload(A.token, dmId, big);
  assert.equal(u1.status, 200);
  const orphanPath = path.join(upDir, u1.data.id + ".bin");
  assert.ok(fs.existsSync(orphanPath));
  const u2 = await upload(A.token, dmId, big);
  assert.equal(u2.status, 413);
  assert.equal(u2.data.error, "quota exceeded");
  for (let i = 0; i < 40 && fs.existsSync(orphanPath); i++) await new Promise((r) => setTimeout(r, 100));
  assert.ok(!fs.existsSync(orphanPath), "اليتيم كنس بعد المهلة (كنس الإقلاع/الدوري)");
});

test("الأدوار: المالك فقط يرقّي + هرمية + حماية المالك", { timeout: 20000 }, async () => {
  gid = (await api("/api/conversations", { method: "POST", token: A.token, body: { type: "group", name: "فريق", members: ["bob"] } })).data.id;
  await api(`/api/conversations/${gid}/members`, { method: "POST", token: A.token, body: { username: "carol" } });
  assert.equal((await api(`/api/conversations/${gid}/members/${B.user.id}/role`, { method: "PATCH", token: B.token, body: { role: "admin" } })).status, 403, "العضو لا يرقّي");
  assert.equal((await api(`/api/conversations/${gid}/members/${B.user.id}/role`, { method: "PATCH", token: A.token, body: { role: "admin" } })).status, 200);
  assert.equal((await api(`/api/conversations/${gid}/members/${C.user.id}/role`, { method: "PATCH", token: A.token, body: { role: "admin" } })).status, 200);
  assert.equal((await api(`/api/conversations/${gid}/members/${A.user.id}`, { method: "DELETE", token: B.token })).status, 403, "المالك محمي");
  assert.equal((await api(`/api/conversations/${gid}/members/${C.user.id}`, { method: "DELETE", token: B.token })).status, 403, "مشرف لا يزيل مشرفًا");
  assert.equal((await api(`/api/conversations/${gid}/members/${C.user.id}`, { method: "DELETE", token: A.token })).status, 200, "المالك يزيل");
});

test("for-member: علاج حي للعضو الفاقد + صلاحيات + 409 + 400", { timeout: 20000 }, async () => {
  const gk = await YijCrypto.generateGroupKey();
  const entries = [];
  for (const who of [A, B]) {
    const w = await YijCrypto.wrapGroupKeyForMember(gk, A.kp.privateKey, who.kp.publicKey);
    entries.push({ userId: who.user.id, ...w });
  }
  assert.equal((await api(`/api/conversations/${gid}/group-key/bulk`, { method: "POST", token: A.token, body: { entries, key_version: 2 } })).status, 200);
  // محو مفتاح B مباشرة من القرص — محاكاة عضو فاتته التغليفة
  const dbx = new DatabaseSync(dbPath);
  dbx.prepare("DELETE FROM group_keys WHERE conversation_id = ? AND user_id = ?").run(gid, B.user.id);
  dbx.close();
  const w = await YijCrypto.wrapGroupKeyForMember(gk, A.kp.privateKey, B.kp.publicKey);
  const fm = await api(`/api/conversations/${gid}/group-key/for-member`, { method: "POST", token: A.token, body: { userId: B.user.id, ...w } });
  assert.equal(fm.status, 200); assert.equal(fm.data.key_version, 2);
  const ck = await api(`/api/conversations/${gid}/group-key`, { token: B.token });
  const kOpen = await YijCrypto.unwrapGroupKey(ck.data, B.kp.privateKey, A.kp.publicKey);
  assert.equal(await YijCrypto.exportAesKey(kOpen), await YijCrypto.exportAesKey(gk), "B فك المفتاح الحالي (مطابقة الخام)");
  // B صار مشرفًا في اختبار الأدوار — نعيد C عضوًا عاديًا لحالة الرفض 403
  await api(`/api/conversations/${gid}/members`, { method: "POST", token: A.token, body: { username: "carol" } });
  assert.equal((await api(`/api/conversations/${gid}/group-key/for-member`, { method: "POST", token: C.token, body: { userId: B.user.id, ...w } })).status, 403, "العضو العادي لا يعالج");
  assert.equal((await api(`/api/conversations/${gid}/group-key/for-member`, { method: "POST", token: A.token, body: { userId: B.user.id, ...w } })).status, 409, "عنده الحالي مسبقًا");
  assert.equal((await api(`/api/conversations/${gid}/group-key/for-member`, { method: "POST", token: A.token, body: { userId: 1, ...w } })).status, 400, "غير عضو (المستخدم 1)");
});

test("المغادرة: نقل الملكية للوريث، وآخر عضو يحذف المحادثة وملفاتها", { timeout: 20000 }, async () => {
  const g2 = (await api("/api/conversations", { method: "POST", token: A.token, body: { type: "group", name: "انتقال", members: ["bob"] } })).data.id;
  assert.equal((await api(`/api/conversations/${g2}/leave`, { method: "POST", token: A.token })).status, 200);
  const members = (await api(`/api/conversations/${g2}/members`, { token: B.token })).data.members;
  assert.equal(members.find((m) => m.id === B.user.id).role, "owner", "الملكية نُقلت لـB");
  // آخر عضو: محادثة منفردة بمرفق — المغادرة تحذف المحادثة والملف من القرص
  const solo = (await api("/api/conversations", { method: "POST", token: C.token, body: { type: "group", name: "منفردة", members: [] } })).data.id;
  const up = await upload(C.token, solo, Buffer.from([5, 5, 5]));
  assert.equal(up.status, 200);
  const fp = path.join(upDir, up.data.id + ".bin");
  assert.ok(fs.existsSync(fp));
  const del = await api(`/api/conversations/${solo}/leave`, { method: "POST", token: C.token });
  assert.equal(del.data.deleted, true);
  for (let i = 0; i < 30 && fs.existsSync(fp); i++) await new Promise((r) => setTimeout(r, 100));
  assert.ok(!fs.existsSync(fp), "ملف آخر عضو حُذف من القرص");
  assert.equal((await api(`/api/conversations/${solo}/messages`, { token: C.token })).status, 403, "المحادثة لم تعد موجودة له");
});

test("Glare: الأصغر معرفًا يتنازل ويستقبل عرض الأكبر ثم يجيب", { timeout: 20000 }, async () => {
  const incB = waitEvent(sb, "call:incoming");
  sa.emit("call:offer", { to: B.user.id, offer: { type: "offer", sdp: "A" }, video: false });
  await incB;
  const glareErr = waitEvent(sa, "call:error");
  const incA = waitEvent(sa, "call:incoming");
  sb.emit("call:offer", { to: A.user.id, offer: { type: "offer", sdp: "B" }, video: true });
  assert.equal((await glareErr).reason, "glare");
  const inc = await incA;
  assert.equal(inc.from, B.user.id);
  assert.equal(inc.offer.sdp, "B");
  assert.equal(inc.video, true);
  const answered = waitEvent(sb, "call:answered");
  sa.emit("call:answer", { to: B.user.id, answer: { type: "answer", sdp: "A2" } });
  await answered;
});

test("إعادة التفاوض: محروسة بالمكالمة النشطة وسقف SDP", { timeout: 20000 }, async () => {
  const guard = noEvent(sb, "call:renegotiate");
  sc.emit("call:renegotiate", { to: B.user.id, offer: { type: "offer", sdp: "X" } }); // بلا مكالمة
  const guard2 = noEvent(sb, "call:renegotiate");
  sa.emit("call:renegotiate", { to: B.user.id, offer: { type: "offer", sdp: "x".repeat(70000) } }); // سقف SDP
  await guard; await guard2;
  const got = waitEvent(sb, "call:renegotiate");
  sa.emit("call:renegotiate", { to: B.user.id, offer: { type: "offer", sdp: "RE" } }); // مكالمة نشطة من الـglare
  assert.equal((await got).from, A.user.id);
  sa.emit("call:end", { to: B.user.id });
});

test("إعادة التشغيل: المنتهي أثناء التوقف يُكنس عند الإقلاع والبيانات تصمد", { timeout: 30000 }, async () => {
  const got = waitEvent(sb, "message");
  sa.emit("message", { conversationId: dmId, ciphertext: "bGFzdA==", iv: "aXY=", type: "text", key_version: 1 });
  const keep = await got;
  for (const s of sockets) s.close();
  await stopServer();
  // حقن رسالة منتهية مباشرة في القرص — محاكاة انتهاء أثناء التوقف
  const db = new DatabaseSync(dbPath);
  const now = Date.now();
  db.prepare("INSERT INTO messages (conversation_id, sender_id, type, ciphertext, iv, ephemeral_ttl, time, key_version) VALUES (?,?,?,?,?,?,?,?)")
    .run(dmId, A.user.id, "text", "Z29uZQ==", "aXY=", 1, now - 5000, 1);
  const expiredId = Number(db.prepare("SELECT MAX(id) m FROM messages").get().m);
  db.close();
  await startServer(); // كنس الإقلاع الفوري يلتقطها
  const { data } = await api(`/api/conversations/${dmId}/messages?limit=200`, { token: A.token });
  assert.ok(!data.messages.some((m) => m.id === expiredId), "المنتهي أثناء التوقف كنس عند الإقلاع");
  assert.ok(data.messages.some((m) => m.id === keep.id), "الرسالة الدائمة صمدت");
  const db2 = new DatabaseSync(dbPath);
  assert.equal(db2.prepare("SELECT COUNT(*) c FROM messages WHERE conversation_id = 1").get().c, 1, "بذرة الترحيل باقية");
  db2.close();
});

test("تغيّر المفت العام يُشعر المحادثات المشتركة لحظيًا", { timeout: 20000 }, async () => {
  sa = sock(A.token); sb = sock(B.token);
  await Promise.all([waitEvent(sa, "connect"), waitEvent(sb, "connect")]);
  sa.emit("join", { conversationId: dmId });
  await new Promise((r) => setTimeout(r, 200));
  const changed = waitEvent(sa, "peer-key:changed");
  const kp2 = await YijCrypto.genKeypair();
  const up = await api("/api/auth/update-public-key", { method: "POST", token: B.token, body: { publicKey: kp2.publicKey, oldPassword: "pass123456" } });
  assert.equal(up.status, 200);
  assert.equal((await changed).userId, B.user.id, "الطرف تلقى الإشعار اللحظي");
});
