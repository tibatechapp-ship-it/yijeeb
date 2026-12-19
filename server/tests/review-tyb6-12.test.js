"use strict";
/* ============================================================
   اختبارات إصلاحات المراجعة TYB-6..TYB-12:
   TYB-8 — pq.js يُحمّل بأمان في أي إصدار ويكشف قدرته، وDocker/render
           موحّدان على Node 24 (تحقق مصدر حرفي).
   TYB-9 — فشل حفظ حالة الرتشة يُبَثُّ حدثًا مرئيًا ويُرفض للمستدعي (عقد fail-closed، PR #39)،
           والعقد المحلي (localStorage) محفوظ لتدفق الخزنة F5-ت13.
   TYB-10 — تنظيف المرفقات اليتيمة: آخر مرجع زال → الصف والملف يُحذفان،
           المرجع المشترك يحمي، والمعرف خارج hex-32 يُتجاهل (H2).
   TYB-11 — فهرس الترحيل المؤشري (conversation_id, id) موجود.
   TYB-12 — مقارنة الدخول الوهمية توحد الاستجابة والزمن، والقائمة النقية
           للجدولة بلا موافقة بينما create/cancel يبقيان خلفها.
   ============================================================ */
const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { validPubKey } = require("./helpers/valid-key");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

// ===== TYB-9: shim localStorage + self (EventTarget) قبل تحميل الوحدة (نفس نمط ratchet.test.js) =====
// ملاحظة: globalThis في Node ليس EventTarget — نشدّ self على EventTarget حقيقي
// لنستطيع التحقق من بث الحدث (في المتصفح self هو EventTarget جاهزًا)
if (typeof globalThis.self === "undefined" || typeof globalThis.self.addEventListener !== "function") {
  globalThis.self = new EventTarget();
}
const LS_STORE = new Map();
globalThis.localStorage = {
  getItem: (k) => (LS_STORE.has(k) ? LS_STORE.get(k) : null),
  setItem: (k, v) => LS_STORE.set(k, String(v)),
  removeItem: (k) => LS_STORE.delete(k),
  key: (i) => [...LS_STORE.keys()][i] ?? null,
  get length() { return LS_STORE.size; },
};
const R = require("../../app/ratchet.js");

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

// ===== TYB-12: بوابة السياسات (وحدوي بلا خادم) =====
const { PolicyGuard } = require("../agents/core/policy.js");
function guardFor(contract) {
  return new PolicyGuard({ get: (n) => (n === contract.name ? { contract } : null) });
}
const ANY_USER = { has: () => true };
const SCHEDULE_CONTRACT = { name: "schedule.manage", permission: null, requires_approval: true };

// ===== خادم داخل العملية لاختبارات TYB-10/11 — البيئة قبل أول require =====
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-tyb-test-"));
process.env.DATA_DIR = TMP;
process.env.JWT_SECRET = "tyb-test-secret-123";
process.env.AGENTS_ENABLED = "0";
process.env.ALERTS_ENABLED = "0";
process.env.PORT = "3239";
let S = null;
before(async () => { S = require("../server.js"); });
after(async () => {
  try { if (S && S.io) S.io.close(); else if (S && S.server) S.server.close(); } catch { /* */ }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

/* ============ TYB-8: توحيد Node 24 + فحص القدرة ============ */
describe("TYB-8: Node 24 موحّد وفحص القدرة في pq.js", () => {
  test("pqSupported تُكشف وتطابق البيئة، وpqEnabled معطل افتراضيًا", () => {
    const pq = require("../pq");
    assert.equal(typeof pq.pqSupported, "function");
    const major = Number(process.versions.node.split(".")[0]);
    assert.equal(pq.pqSupported(), major >= 24);
    assert.equal(pq.pqEnabled(), false);
  });
  test("Dockerfile وrender.yaml على Node 24 (تحقق مصدر حرفي)", () => {
    const root = path.join(__dirname, "..", "..");
    const docker = fs.readFileSync(path.join(root, "Dockerfile"), "utf8");
    assert.match(docker, /FROM node:24-alpine/);
    const render = fs.readFileSync(path.join(root, "render.yaml"), "utf8");
    assert.doesNotMatch(render, /22\.14\.0/);
    assert.match(render, /24\.23\.0/);
  });
});

/* ============ TYB-9: فشل حفظ الرتشة مرئي ============ */
describe("TYB-9: فشل حفظ حالة الرتشة مرئي لا صامت", () => {
  test("امتلاء الحصة يبث yijeeb:ratchet-storage-error ويرمي للمستدعي (عقد الإرسال الممنوع)", async () => {
    // تدقيق التقرير الخارجي (P1): العقد الجديد — الفشل مرئي (حدث) وواصل للمستدعي
    // (رمي بكود YJ_RATCHET_PERSIST_FAILED) حتى يمنع مسار الإرسال إرسال الرسالة.
    const events = [];
    const listener = (e) => events.push(e.detail);
    self.addEventListener("yijeeb:ratchet-storage-error", listener);
    const origSet = localStorage.setItem;
    localStorage.setItem = () => { const err = new Error("quota exceeded"); err.name = "QuotaExceededError"; throw err; };
    let thrown = null;
    try { await R.saveState("conv-x", "t1", { v: 1, RK: "k" }); }
    catch (e) { thrown = e; }
    finally {
      localStorage.setItem = origSet;
      self.removeEventListener("yijeeb:ratchet-storage-error", listener);
    }
    // العقد الجديد (PR #39): الفشل مرئي عبر الحدث ولا يبدو نجاحًا للمستدعي
    assert.ok(caught, "saveState يجب أن يرفض عند فشل التخزين");
    assert.equal(caught.name, "QuotaExceededError");
    assert.equal(events.length, 1);
    assert.equal(events[0].op, "حفظ");
    assert.match(events[0].message, /quota/);
    assert.ok(thrown, "فشل الحفظ يصل المستدعي — لا ابتلاع");
    assert.equal(thrown.code, "YJ_RATCHET_PERSIST_FAILED");
  });
  test("الحفظ السليم يعمل — العقد محفوظ (roundtrip/drop/null)", async () => {
    const st = { v: 1, RK: "rk", DHs: { pub: "p", priv: "q" }, MKSKIPPED: {} };
    await R.saveState("conv-y", "t2", st);
    assert.deepEqual(await R.loadState("conv-y", "t2"), st);
    assert.equal(await R.loadState("conv-z", "nope"), null);
    await R.dropState("conv-y", "t2");
    assert.equal(await R.loadState("conv-y", "t2"), null);
  });
});

/* ============ TYB-10: تنظيف المرفقات اليتيمة ============ */
describe("TYB-10: تنظيف المرفقات اليتيمة", () => {
  test("آخر مرجع زال → الصف والملف يُحذفان؛ المشترك ينجو؛ المشوه يُتجاهل", async () => {
    const { stmts, db } = require("../db");
    const now = Date.now();
    const u = stmts.insertUser.run("tyb_user", "hash-x", "A".repeat(80), null, "ar", now);
    const uid = u.lastInsertRowid;
    const c = stmts.insertConv.run("group", "tyb", uid, now);
    const cid = c.lastInsertRowid;
    const a1 = "a".repeat(32), a2 = "b".repeat(32);
    const upDir = path.join(TMP, "uploads");
    fs.writeFileSync(path.join(upDir, a1 + ".bin"), "x1");
    fs.writeFileSync(path.join(upDir, a2 + ".bin"), "x2");
    stmts.insertAttachment.run(a1, cid, uid, 2, now);
    stmts.insertAttachment.run(a2, cid, uid, 2, now);
    const ins = db.prepare(
      "INSERT INTO messages (conversation_id, sender_id, type, ciphertext, iv, ephemeral_ttl, time, key_version, attachment_id) VALUES (?, ?, 'text', 'ct', 'iv', 0, ?, 1, ?)"
    );
    ins.run(cid, uid, now, a1);
    ins.run(cid, uid, now, a1); // مرجع ثانٍ لنفس المرفق
    ins.run(cid, uid, now, a2); // المرجع الوحيد لـ a2

    // حذف رسالة a2 الوحيدة أولًا — عندها فقط يصبح مرفقها يتيمًا
    db.prepare("DELETE FROM messages WHERE attachment_id = ?").run(a2);

    S.purgeOrphanAttachments([a1, a2, "not-hex!!", null]); // المشوه والفارغ يُتجاهلان
    await wait(60); // حذف الملف غير متزامن (fs.promises.unlink) — ننتظر اكتماله
    assert.ok(db.prepare("SELECT 1 FROM attachments WHERE id = ?").get(a1), "المرفق المشترك ينجو");
    assert.equal(db.prepare("SELECT 1 FROM attachments WHERE id = ?").get(a2), undefined, "صف اليتيم حُذف");
    assert.equal(fs.existsSync(path.join(upDir, a2 + ".bin")), false, "ملف اليتيم حُذف");
    assert.equal(fs.existsSync(path.join(upDir, a1 + ".bin")), true, "ملف المشترك باقٍ");

    db.prepare("DELETE FROM messages WHERE attachment_id = ?").run(a1); // زال آخر مرجع
    S.purgeOrphanAttachments([a1]);
    await wait(60);
    assert.equal(db.prepare("SELECT 1 FROM attachments WHERE id = ?").get(a1), undefined, "المشترك حُذف بعد زوال آخر مرجع");
    assert.equal(fs.existsSync(path.join(upDir, a1 + ".bin")), false);
  });
});

/* ============ TYB-11: فهرس الترحيل المؤشري ============ */
test("TYB-11: فهرس messages(conversation_id, id) موجود", () => {
  const { db } = require("../db");
  const idx = db.prepare("SELECT name FROM sqlite_master WHERE type='index' AND name='idx_messages_conv_id'").get();
  assert.ok(idx, "الفهرس المركب مفقود");
});

/* ============ TYB-12 (أ): بوابة الموافقة ============ */
describe("TYB-12: القائمة النقية للجدولة بلا موافقة", () => {
  const g = guardFor(SCHEDULE_CONTRACT);
  test("op=list النقية والافتراضية بلا موافقة", () => {
    assert.equal(g.decide("schedule.manage", ANY_USER, { op: "list" }).requires_approval, false);
    assert.equal(g.decide("schedule.manage", ANY_USER, {}).requires_approval, false);
  });
  test("create/cancel وكل نية كتابة تبقى خلف الموافقة الإلزامية", () => {
    assert.equal(g.decide("schedule.manage", ANY_USER, { op: "create", text: "تقرير", action: { tool: "task.create", args: {} } }).requires_approval, true);
    assert.equal(g.decide("schedule.manage", ANY_USER, { op: "list", text: "مشبوهة" }).requires_approval, true);
    assert.equal(g.decide("schedule.manage", ANY_USER, { op: "list", at_ms: 99 }).requires_approval, true);
    assert.equal(g.decide("schedule.manage", ANY_USER, { op: "cancel", schedule_id: "s1" }).requires_approval, true);
  });
  test("الاستثناء للجدولة حصرًا — أدوات أخرى بقائمة تظل خلف الموافقة", () => {
    const tm = guardFor({ name: "task.manage", permission: null, requires_approval: true });
    assert.equal(tm.decide("task.manage", ANY_USER, { op: "list" }).requires_approval, true);
  });
  test("الصلاحية الناقصة تُرفض قبل أي شيء كما كان", () => {
    const gg = guardFor({ name: "schedule.manage", permission: "schedule.manage", requires_approval: true });
    const d = gg.decide("schedule.manage", { has: () => false }, { op: "list" });
    assert.equal(d.allowed, false);
  });
});

/* ============ TYB-12 (ب): توحيد مسار الدخول غير الموجود ============ */
describe("TYB-12: مستخدم غير موجود = كلمة مرور خاطئة (بلا تعداد بالتوقيت)", () => {
  const PORT2 = 3240;
  const BASE2 = `http://127.0.0.1:${PORT2}`;
  const TMP2 = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-tyb-auth-"));
  let child = null;
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  before(async () => {
    child = spawn(process.execPath, [path.join(__dirname, "..", "server.js")], {
      cwd: path.join(__dirname, ".."),
      env: { ...process.env, PORT: String(PORT2), DATA_DIR: TMP2, JWT_SECRET: "tyb-auth-secret", AGENTS_ENABLED: "0", ALERTS_ENABLED: "0" },
      stdio: "ignore",
    });
    for (let i = 0; i < 80; i++) {
      try { const r = await fetch(BASE2 + "/health"); if (r.ok) return; } catch { /* لم يبدأ بعد */ }
      await wait(100);
    }
    throw new Error("server2 did not start");
  });
  after(async () => {
    if (child) { try { child.kill("SIGTERM"); } catch { /* */ } }
    try { fs.rmSync(TMP2, { recursive: true, force: true }); } catch { /* */ }
  });
  const login = (username, password) => fetch(BASE2 + "/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  test("نفس الحالة ونفس المتن، وزمن المسار بلا حساب يوحي بمقارنة bcrypt فعلية", async () => {
    const reg = await fetch(BASE2 + "/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "tyb_login_user", password: "secret123", publicKey: validPubKey(), locale: "ar" }),
    });
    assert.equal(reg.status, 200);
    const t1 = Date.now();
    const r1 = await login("ghost_no_such_user", "whatever-pass");
    const d1 = Date.now() - t1;
    const r2 = await login("tyb_login_user", "wrong-password-1");
    assert.equal(r1.status, 401);
    assert.equal(r2.status, 401);
    assert.deepEqual(await r1.json(), await r2.json(), "المتنان متطابقان");
    // TYB-12: المسار بلا حساب كان يعود فورًا (<5ms) — الآن يجري مقارنة bcrypt كاملة
    assert.ok(d1 > 25, "زمن المسار بلا حساب " + d1 + "ms — مقارنة الموحدة مفقودة؟");
  });
});
