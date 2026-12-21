"use strict";
/* ============================================================
   W5.2 (DB-014): طابور محو الوكلاء الدائم (نمط Outbox) — اختبارات
   على node:sqlite حقيقية بلا محاكاة: الالتزام داخل معاملة، بقاء الفشل،
   صرف الصحة، دمج التكرار، رفض الشاذ، والرصد التشغيلي في /health/deep.
   الكود القديم كان يحاول المحو مرة بعد COMMIT وبصمت عند الفشل — كل
   عقد هنا يفشل على ذلك السلوك.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");

const { createAgentPurgeQueue, PURGE_KEY } = require("../agent-purge-queue.js");
const alerts = require("../alerts.js");

function mkDb() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-purge-queue-"));
  const file = path.join(dir, "t.db");
  const db = new DatabaseSync(file);
  db.exec("CREATE TABLE db_meta (key TEXT PRIMARY KEY, value TEXT)");
  db.name = file;
  return db;
}

function pendingOf(db) {
  const row = db.prepare("SELECT value FROM db_meta WHERE key = ?").get(PURGE_KEY);
  return row && row.value ? JSON.parse(row.value) : [];
}

test("DB-014: enqueue داخل معاملة — إما تُلتزم النية مع الحذف أو تُرجع (نمط Outbox)", () => {
  const db = mkDb();
  const q = createAgentPurgeQueue({ db, getRuntime: () => null, retryMs: 3600_000 });
  // التراجع عن المعاملة يرجع نية المحو معه — لا حذف حساب بلا نية محو دائمة
  db.exec("BEGIN");
  assert.equal(q.enqueue(7), true);
  db.exec("ROLLBACK");
  assert.deepEqual(pendingOf(db), [], "ROLLBACK أرجع النية — المعاملة المشتركة فعالة");
  // الالتزام يثبتها
  db.exec("BEGIN");
  q.enqueue(7);
  db.exec("COMMIT");
  assert.deepEqual(pendingOf(db), [7]);
  q.stop();
  db.close();
});

test("DB-014: التكرار يُدمج والمدخلات الشاذة تُرفض بلا كتابة", () => {
  const db = mkDb();
  const q = createAgentPurgeQueue({ db, getRuntime: () => null, retryMs: 3600_000 });
  q.enqueue(42); q.enqueue(42); q.enqueue(42);
  assert.deepEqual(pendingOf(db), [42], "لا تكرار في الطابور");
  assert.equal(q.enqueue(0), false);
  assert.equal(q.enqueue(-5), false);
  assert.equal(q.enqueue("x"), false);
  assert.equal(q.enqueue(null), false);
  assert.deepEqual(pendingOf(db), [42], "الشاذ لم يدخل الطابور");
  q.stop();
  db.close();
});

test("DB-014: فشل المحو يبقى معلقًا ويُسجل — والصرف التالي على runtime صحي ينجح", () => {
  const db = mkDb();
  const warnings = [];
  const q = createAgentPurgeQueue({
    db,
    getRuntime: () => null, // الانهيار قبل جاهزية الوكلاء
    logger: { warn: (l) => warnings.push(l) },
    retryMs: 3600_000,
  });
  q.enqueue(11); q.enqueue(12);
  assert.equal(q.drain(), 2, "بلا runtime: لا صرف — النية تبقى (كان الكود القديم يضيعها بصمت)");

  // runtime فاشل: المحو يفشل ويبقى + سجل منظّم بلا رمي
  const failing = { purgeUser: () => { throw new Error("agents.db locked"); } };
  const q2 = createAgentPurgeQueue({ db, getRuntime: () => failing, logger: { warn: (l) => warnings.push(l) }, retryMs: 3600_000 });
  assert.equal(q2.drain(), 2, "فشل المحو يبقى معلقًا لإعادة المحاولة");
  assert.equal(warnings.length, 2, "كل فشل مرئي في السجل — لا صمت");
  const logLine = JSON.parse(warnings[0]);
  assert.equal(logLine.src, "agents-purge");
  assert.equal(logLine.lvl, "warn");
  assert.match(logLine.err, /locked/);

  // runtime صحي: صرف كامل بنفس الترتيب
  const purged = [];
  const q3 = createAgentPurgeQueue({ db, getRuntime: () => ({ purgeUser: (id) => purged.push(id) }), retryMs: 3600_000 });
  assert.equal(q3.drain(), 0, "الصرف كامل — الطابور فارغ");
  assert.deepEqual(purged, [11, 12], "المحو بنفس هويات الطابور");
  assert.deepEqual(pendingOf(db), []);
  [q, q2, q3].forEach((x) => x.stop());
  db.close();
});

test("DB-014: /health/deep يرصد الطابور بدقة — 0 أخضر وأي معلق أحمر", () => {
  const db = mkDb();
  alerts._resetCooldown();
  let r = alerts.collectChecks({ db, counters: {}, freeMbProbe: () => 50_000 });
  let c = r.checks.find((x) => x.name === "pending_agent_purges");
  assert.ok(c && c.ok === true && c.detail === "pending=0", "طابور فارغ = فحص أخضر");

  db.prepare("INSERT INTO db_meta (key, value) VALUES (?, ?)").run(PURGE_KEY, JSON.stringify([42, 77]));
  r = alerts.collectChecks({ db, counters: {}, freeMbProbe: () => 50_000 });
  c = r.checks.find((x) => x.name === "pending_agent_purges");
  assert.ok(c && c.ok === false && c.detail === "pending=2", "محو عالق = فشل تشغيلي مرئي — كان صامتًا قبل W5.2");
  db.close();
});

test("DB-014-ربط: DELETE /api/account يسجل النية داخل المعاملة ويصرف بعد الالتزام", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const ROOT = path.resolve(__dirname, "../..");
  const src = fs.readFileSync(path.join(ROOT, "server/server.js"), "utf8");
  const commitIdx = src.indexOf('agentPurgeQueue.enqueue(u.id);\n    db.exec("COMMIT");');
  assert.ok(commitIdx > 0, "النية تُسجل قبل COMMIT مباشرة — داخل المعاملة");
  const drainIdx = src.indexOf("agentPurgeQueue.drain();", commitIdx);
  assert.ok(drainIdx > commitIdx, "الصرف الفوري بعد الالتزام");
  assert.ok(src.includes("const agentPurgeQueue = createAgentPurgeQueue({ db, getRuntime: () => agentsRuntime });"),
    "الطابور مربوط بdb مع getter حي للruntime");
  assert.ok(src.includes("const leftPending = agentPurgeQueue.drain();"), "صرف الوريثة عند الإقلاع (انهيار قبل W5.2)");
});
