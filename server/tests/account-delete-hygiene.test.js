"use strict";
/* ============================================================
   KWAEN-4: نظافة حذف الحساب — عقد العيوب المؤكدة في التدقيق:
   1) BK-003: حساب بكلمة مرور رُبط بجوجل كان يقفز فوق تأكيد الحذف
   2) BK-002/DB-001/DB-002: device_events وtotp_recovery وtotp_secret
      كانت تنجو من معاملة الحذف
   3) DB-003: علم التدوير لم يُرفع على محادثاته الجماعية
   4) BK-001/DB-004: المحادثات التي صارت بلا أعضاء + مرفقاتها وملفاتها
      كانت تبقى إلى الأبد
   5) AG-004 (عبر المحرك): معرف موافقة مزور لا ينفذ أبدًا
   6) AG-009: سجل الوكلاء يُحيَّر محتوى المحذوف وتبقى سلسلته سليمة
   (ملف مفقود من فرع kwaen4 المعلّق رغم إشارة package.json إليه)
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { generateKeyPairSync, randomBytes } = require("crypto");

const PORT = 3277;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-accdel-hygiene-"));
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
  return { status: r.status, data: await r.json().catch(() => ({})) };
}
function genPubB64() {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const der = publicKey.export({ type: "spki", format: "der" });
  return der.subarray(der.length - 65).toString("base64");
}
async function register(username) {
  const r = await api("/api/auth/register", { body: { username, password: "Passw0rd!hygiene", publicKey: genPubB64() } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  return { token: r.data.access_token ?? r.data.token, id: r.data.user.id, username };
}
function dbFile() { return path.join(TMP, "yijeeb.db"); }
function q(sql, params = []) {
  // قراءة مباشرة من ملف القاعدة بعميل منفصل (الخادم مغلق الاتصال المنطقي فقط وقتها لا يهم —
  // node:sqlite readonly عبر فتح ثانٍ في نفس العملية الاختبارية)
  const { DatabaseSync } = require("node:sqlite");
  const d = new DatabaseSync(dbFile(), { readOnly: true });
  try { return d.prepare(sql).all(...params); } finally { d.close(); }
}
function q1(sql, params = []) { return q(sql, params)[0]; }

let victim = null, keeper = null, groupId = 0;

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "hygiene-secret", AGENTS_ENABLED: "1" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
  victim = await register("hy" + randomBytes(3).toString("hex"));
  keeper = await register("hk" + randomBytes(3).toString("hex"));
  // مجموعة فيها الاثنان — لفحص علم التدوير (DB-003)
  const g = await api("/api/conversations", { token: keeper.token, body: { type: "group", name: "hy-group", members: [victim.username] } });
  assert.equal(g.status, 200);
  groupId = g.data.id;
  // بذور بقايا (BK-002/DB-001/DB-002): حدث جهاز + رموز استرداد + مفتاح قصة لغيره —
  // تُزرع مباشرة كما يفعل مسار google_sub أدناه، لأن logDeviceEvent يقتصر على مسارات الربط
  const { DatabaseSync } = require("node:sqlite");
  const d = new DatabaseSync(dbFile());
  d.prepare("INSERT INTO device_events (user_id, device_id, event, at) VALUES (?, ?, ?, ?)").run(victim.id, "dev-x", "register", Date.now());
  d.prepare("INSERT OR IGNORE INTO totp_recovery (user_id, code_hash) VALUES (?, ?)").run(victim.id, "deadbeef" + victim.id);
  d.close();
});

after(async () => {
  if (child) { child.kill("SIGKILL"); await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("BK-003: حساب بكلمة مرور + ربط جوجل (محاكاة google_sub) — الحذف بلا كلمة مرور يُرفض 400", async () => {
  // نحاكي الربط: نضع google_sub على حساب الضحية مباشرة كما يفعل مسار /api/auth/google
  const { DatabaseSync } = require("node:sqlite");
  const d = new DatabaseSync(dbFile());
  d.prepare("UPDATE users SET google_sub = ? WHERE id = ?").run("mock-sub-" + victim.id, victim.id);
  d.close();
  const r = await api("/api/account", { method: "DELETE", token: victim.token });
  assert.equal(r.status, 400, "كان يقفز فوق التأكيد لصاحب google_sub: " + r.status);
});

test("تدفق الحذف الصحيح بكلمة المرور: 204 وكل البقايا ممسوحة", async () => {
  // مرفق في محادثة الضحية ذاتية (يتيمة بعد حذفه — BK-001/DB-004)
  const dm = await api("/api/conversations", { token: victim.token, body: { type: "dm", members: [] } });
  const att = await fetch(`${BASE}/api/attachments?conversationId=${dm.data.id}`, {
    method: "POST", headers: { Authorization: "Bearer " + victim.token, "Content-Type": "application/octet-stream" },
    body: Buffer.from("hygiene-attachment-payload"),
  });
  assert.equal(att.status, 200);
  const attId = (await att.json()).id;
  const attPath = path.join(TMP, "uploads", attId + ".bin");
  assert.ok(fs.existsSync(attPath), "ملف المرفق يجب أن يوجد قبل الحذف");

  const r = await api("/api/account", { method: "DELETE", token: victim.token, body: { password: "Passw0rd!hygiene" } });
  assert.equal(r.status, 204, JSON.stringify(r.data));

  await wait(300);
  // تحيير الصف
  const u = q1("SELECT username, google_sub, totp_secret, totp_enabled, public_key FROM users WHERE id = ?", [victim.id]);
  assert.ok(u.username.startsWith("deleted_"), "الصف محيّر");
  assert.equal(u.google_sub, null, "الربط الجوجلي المزيف محيًى");
  assert.equal(u.public_key, null);
  assert.equal(u.totp_secret, null, "DB-002: سر TOTP كان يبقى");
  assert.equal(u.totp_enabled, 0, "DB-002: علم TOTP كان يبقى");
  // بقايا الجداول (DB-001/DB-002)
  for (const [tbl, col] of [["device_events", "user_id"], ["totp_recovery", "user_id"], ["story_keys", "user_id"],
    ["sessions", "user_id"], ["refresh_tokens", "user_id"], ["prekeys", "user_id"], ["devices", "user_id"]]) {
    const c = q1(`SELECT COUNT(*) AS c FROM ${tbl} WHERE ${col} = ?`, [victim.id]).c;
    assert.equal(c, 0, `جدول ${tbl} يحتفظ بصفوف للمحذوف (${c})`);
  }
  // BK-001/DB-004: المحادثة اليتيمة ورسائلها ومرفقها وملفه
  const orphan = q1("SELECT COUNT(*) AS c FROM conversations WHERE id = ?", [dm.data.id]).c;
  assert.equal(orphan, 0, "المحادثة التي صارت بلا أعضاء كانت تبقى");
  const attRow = q1("SELECT COUNT(*) AS c FROM attachments WHERE id = ?", [attId]).c;
  assert.equal(attRow, 0, "صف المرفق كان يبقى");
  assert.ok(!fs.existsSync(attPath), "ملف المرفق كان يبقى على القرص إلى الأبد");
  // DB-003: علم التدوير على المجموعة
  const g = q1("SELECT key_rotation_pending FROM conversations WHERE id = ?", [groupId]);
  assert.equal(g.key_rotation_pending, 1, "علم التدوير لم يُرفع بعد خروج العضو بحذف الحساب");
  // البقاء سليم: keeper ما زال يعمل
  const ping = await api("/api/conversations", { token: keeper.token, method: "GET" });
  assert.equal(ping.status, 200);
});

test("AG-004: معرف موافقة مزور لا ينفذ أداة requires_approval (بوابة الربط)", async () => {
  // عبر الوكلاء على نفس الخادم: جدولة تنفيذ بمعرف مصطنع صراحةً → مرفوض
  const rt = require("../agents/index.js");
  assert.ok(typeof rt.build_runtime === "function");
  // بناء runtime معزول على مجلد مؤقت — نفس عقد agents-atrest
  const rtDir = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-rt-"));
  try {
    const runtime = rt.build_runtime({ dataDir: rtDir, users: () => ({ has: () => true }), emitToUser: () => {}, yijeeb: null, push: null });
    const rec = runtime.engine.execute({ tool: "task.create", args: { title: "مهمة اختبار بوابة" } }, "99", "FAKE_APPROVAL_NOT_REAL");
    assert.equal(rec.status, "rejected", "كان ينفذ بمعرف نصي مصطنع");
    // TEST-003 (W4): العقد يرفض غير النص صراحة — كان يمرر boolean حيث الحالة نصية
    // (node:sqlite على 24.11 يرفض الربط بينما يقبل على 24.23+ — فشل ضمن مدى engines)
    assert.throws(() => runtime.store.listTasks("99", true, 100), TypeError, "boolean ليس حالة صالحة");
    const tasks = runtime.store.listTasks("99", null, 100);
    assert.equal(tasks.length, 0, "لا مهمة تُنشأ بلا موافقة حقيقية");
    runtime.stop();
  } finally { try { fs.rmSync(rtDir, { recursive: true, force: true }); } catch { /* */ } }
});

test("AG-009: أحداث سجل الوكلاء للمحذوف تُحيَّر والسلسلة تبقى سليمة", async () => {
  const rt = require("../agents/index.js");
  const rtDir = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-rt2-"));
  try {
    const runtime = rt.build_runtime({ dataDir: rtDir, users: () => ({ has: () => true }), emitToUser: () => {}, yijeeb: null, push: null });
    const uid = "victim-agent-user";
    runtime.ledger.append("approval.requested", uid, { tool: "task.create", summary: "إنشاء مهمة: تحويل مبلغ سرّي للعميل X" });
    runtime.ledger.append("execution.started", uid, { job_id: "j1", tool: "kb.write" });
    runtime.ledger.append("other.event", "someone-else", { tool: "kb.write" });
    const before = runtime.ledger.verifyIntegrity();
    assert.equal(before.ok, true);
    const res = runtime.ledger.anonymizeUser(uid);
    assert.ok(res.rewritten >= 2, "حدثا المستخدم أُعيدت كتابتهما");
    const after = runtime.ledger.verifyIntegrity();
    assert.equal(after.ok, true, "السلسلة بعد إعادة البناء: " + JSON.stringify(after.problems));
    const all = JSON.stringify(runtime.store.allLedgerEvents());
    assert.ok(!all.includes("تحويل مبلغ سرّي"), "محتوى المستخدم كان يبقى في السجل إلى الأبد");
    assert.ok(!all.includes('"actor":"' + uid + '"'), "معرف المحذوف كان يبقى actor");
    runtime.stop();
  } finally { try { fs.rmSync(rtDir, { recursive: true, force: true }); } catch { /* */ } }
});
