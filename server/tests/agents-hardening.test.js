"use strict";
/* ============================================================
   تدقيق التقرير الخارجي — تحصينات الوكلاء:
   1) المدقق المستقل صارم: receipt بـfound:false يرفض، ونوع دليل مجهول يرفض.
   2) CommDraftTool فشل مغلق: خطأ SQL في فحص العضوية = رفض لا متابعة.
   3) الاستيراد ذري: فشل منتصف الدفعة = تراجع كامل.
   4) الجدولة: مطالبة ذرية (pending→running) + استرجاع إقلاع للعالق.
   5) المالك في الاستعلام نفسه: getMemory/getNotification.
   6) تعقيم استثناءات الأدوات: العميل يرى معرف الحادثة لا التفاصيل.
   7) الأعمدة الحساسة الجديدة (title/description/name/reason) مشفرة على القرص.
   ============================================================ */
const { test, describe, before } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { DatabaseSync } = require("node:sqlite");

const { build_runtime } = require("../agents/index");
const { IndependentVerifier } = require("../agents/verification/verifier");
const { ToolResult, EvidenceArtifact, ExecutionRecord } = require("../agents/core/models");
const { AgentStore } = require("../agents/execution/store");

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-agents-hard-"));
const YIJB_DB = path.join(TMP, "yijeeb.db");

function seedYijeeb() {
  const db = new DatabaseSync(YIJB_DB);
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, public_key TEXT, created_at INTEGER);
    CREATE TABLE conversations (id INTEGER PRIMARY KEY, type TEXT, created_at INTEGER);
    CREATE TABLE conversation_members (conversation_id INTEGER, user_id INTEGER, role TEXT, joined_at INTEGER, last_read_id INTEGER DEFAULT 0);
    CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, conversation_id INTEGER, sender_id INTEGER, type TEXT, ciphertext TEXT, iv TEXT, ephemeral_ttl INTEGER DEFAULT 0, time INTEGER, key_version INTEGER DEFAULT 1);
  `);
  db.prepare("INSERT INTO users (id, username, public_key, created_at) VALUES (?, ?, ?, ?)").run(11, "alice", "pk_a", Date.now());
  db.prepare("INSERT INTO users (id, username, public_key, created_at) VALUES (?, ?, ?, ?)").run(22, "bob", "pk_b", Date.now());
  db.prepare("INSERT INTO conversations (id, type, created_at) VALUES (?, ?, ?)").run(1, "dm", Date.now());
  db.prepare("INSERT INTO conversation_members VALUES (?, ?, ?, ?, 0)").run(1, 11, "member", Date.now());
  db.prepare("INSERT INTO conversation_members VALUES (?, ?, ?, ?, 0)").run(1, 22, "member", Date.now());
  db.close();
}
seedYijeeb();

function fakeIo() {
  const emitted = [];
  const sockets = new Map();
  sockets.set("s1", { user: { id: 11 }, emit: (ev, pl) => emitted.push({ uid: 11, ev, pl }) });
  return { io: { sockets: { sockets } }, emitted };
}
const fio = fakeIo();
const rt = build_runtime({ dataDir: TMP, io: fio.io, pushModule: null, yijeebDbPath: YIJB_DB });
const { engine, registry, store, orchestrator } = rt;

before(() => { /* runtime جاهز */ });

/* ---------------- 1) المدقق المستقل الصارم ---------------- */
describe("المدقق الصارم: receipt فاشل ونوع مجهول يرفضان", () => {
  const v = new IndependentVerifier();
  const okResult = ToolResult({ success: true, data: { op: "x" } });

  test("receipt مع found:false → فشل تحقق (كان يجتاز)", () => {
    const rec = v.verify({ tool: "data.query", args: {} }, okResult,
      [EvidenceArtifact("receipt", "تحذير: عمود حساس في الناتج!", { found: false })], null);
    assert.equal(rec.valid, false);
    assert.ok(rec.reasons.length >= 1);
  });
  test("receipt مع found:true → نجاح", () => {
    const rec = v.verify({ tool: "x", args: {} }, okResult,
      [EvidenceArtifact("receipt", "سليم", { found: true })], null);
    assert.equal(rec.valid, true);
  });
  test("receipt بلا found يبقى دليلًا وصفيًا", () => {
    const rec = v.verify({ tool: "x", args: {} }, okResult,
      [EvidenceArtifact("receipt", "كشف اللغة: ar")], null);
    assert.equal(rec.valid, true);
  });
  test("نوع دليل مجهول → رفض (كان يُقبل دليلًا إيجابيًا)", () => {
    const rec = v.verify({ tool: "x", args: {} }, okResult,
      [EvidenceArtifact("mystery_kind", "دليل مجهول", { whatever: true })], null);
    assert.equal(rec.valid, false);
    assert.ok(rec.reasons.some((r) => r.includes("مجهول النوع")), "رسالة main YJ4-001");
  });
  test("readback فاشل يبقى فاشلًا (توافق سابق مع العقد القديم)", () => {
    const rec = v.verify({ tool: "x", args: {} }, okResult,
      [EvidenceArtifact("readback", "غير موجود", { found: false })], null);
    assert.equal(rec.valid, false);
  });
});

/* ---------------- 2) CommDraftTool — فشل مغلق ---------------- */
describe("CommDraftTool: تعذر إثبات العضوية = رفض", () => {
  test("خطأ SQL في فحص العضوية يرفض العملية ولا مسودة ولا بث", () => {
    const tool = registry.get("comm.draft");
    // سَمّ prepare ليُرمي داخل فحص العضوية — القاعدة موجودة لكن الاستعلام يفشل
    const yb = tool.ctx.yijeeb;
    const origPrepare = yb.db.prepare.bind(yb.db);
    yb.db.prepare = () => { throw new Error("SQLITE_CORRUPT: تفاصيل داخلية"); };
    let res = null;
    try {
      res = tool.execute({ conversation_id: 1, text: "مسودة قاتلة" }, "11");
    } finally {
      yb.db.prepare = origPrepare;
    }
    assert.equal(res.success, false);
    assert.match(res.error, /فشل مغلق/);
    // لا مسودة أُدرجة ولا بث حصل (فحص المخزن مباشرة — لا قائمة مسودات في العقد)
    const rawDrafts = store.db.prepare("SELECT COUNT(*) AS n FROM drafts WHERE owner_id = '11'").get().n;
    assert.equal(rawDrafts, 0, "لا مسودة أُنشئة عند فشل التحقق");
    assert.equal(fio.emitted.filter((e) => e.ev === "agent:draft").length, 0, "لا بث مسودة");
  });
  test("غير المنتسب يُرفض كما كان، والمنتسب ينجح", () => {
    const tool = registry.get("comm.draft");
    const outsider = tool.execute({ conversation_id: 1, text: "x" }, "22");
    // 22 منتسب في conv 1 حسب البذرة — نستخدم محادثة 99 غير موجودة
    const noConv = tool.execute({ conversation_id: 99, text: "x" }, "22");
    assert.equal(noConv.success, false);
    assert.match(noConv.error, /لا تنتسب/);
    const insider = tool.execute({ conversation_id: 1, text: "مسودة سليمة" }, "11");
    assert.equal(insider.success, true);
    void outsider;
  });
});

/* ---------------- 3) الاستيراد الذري ---------------- */
describe("ImportDataTool: فشل منتصف الدفعة = تراجع كامل", () => {
  test("ثلاث عناصر سليمة ثم فشل قسري → صفر عناصر مُدرجة", () => {
    const tool = registry.get("import.data");
    const origInsertKb = store.insertKb.bind(store);
    let calls = 0;
    store.insertKb = (e) => {
      calls += 1;
      if (calls === 3) throw new Error("انقطاع قسري في منتصف الدفعة");
      return origInsertKb(e);
    };
    let res = null;
    try {
      res = tool.execute({ kind: "kb", items: [
        { key: "k1", value: "v1" }, { key: "k2", value: "v2" },
        { key: "k3", value: "v3" }, { key: "k4", value: "v4" },
      ] }, "11");
    } finally {
      store.insertKb = origInsertKb;
    }
    assert.equal(res.success, false);
    assert.match(res.error, /تراجع ذري/);
    // لا شيء من الدفعة نجى — ك1 وك2 تراجعا مع الفشل في ك3
    const kb = store.listKb("11", 200);
    assert.ok(!kb.some((r) => r.key === "k1"), "k1 تراجع");
    assert.ok(!kb.some((r) => r.key === "k2"), "k2 تراجع");
    assert.ok(!kb.some((r) => r.key === "k4"), "k4 لم يُدرج أصلًا");
  });
  test("استيراد سليم كامل ينجح (الوظيفة الطبيعية محفوظة)", () => {
    const tool = registry.get("import.data");
    const res = tool.execute({ kind: "kb", items: [{ key: "سليم1", value: "قيمة" }] }, "11");
    assert.equal(res.success, true);
    assert.equal(res.data.import.inserted, 1);
  });
});

/* ---------------- 4) الجدولة: مطالبة ذرية واسترجاع إقلاع ---------------- */
describe("الجدولة: المطالبة الذرية واسترجاع العالق", () => {
  test("claimDueSchedule: مطالبة واحدة تفوز والثانية تُرفض", () => {
    store.insertSchedule({ id: "sched_h1", owner_id: "11", text: "t", run_at: Date.now() - 1000, action_json: JSON.stringify({ tool: "kb.write", args: { op: "write", key: "x", value: "y" }, summary: "s" }), approval_id: "", created_at: new Date().toISOString() });
    assert.equal(store.claimDueSchedule("sched_h1"), true, "أول مطالبة تفوز (pending→executing ذريًا — عقد main KWAEN-4/AG-006)");
    assert.equal(store.claimDueSchedule("sched_h1"), false, "المطالبة الثانية تُرفض — لا تنفيذ مزدوج");
    // الدورة تنسحب (المطالبة فشلت) — السجل ظل executing حتى التسوية اليدوية
    store.markScheduleExecuted("sched_h1", "executed");
    const row = store.getSchedule("sched_h1", "11");
    assert.equal(row.status, "executed");
  });
  test("استرجاع الإقلاع: executing عالق يعود pending ويُعاد محاولته (at-least-once)", () => {
    store.insertSchedule({ id: "sched_h2", owner_id: "11", text: "t", run_at: Date.now() - 1000, action_json: JSON.stringify({ tool: "kb.write", args: { op: "write", key: "z", value: "z" } }), approval_id: "", created_at: new Date().toISOString() });
    store.claimDueSchedule("sched_h2"); // عملية انقطعت قبل التسوية — executed_at = الآن
    // main: cutoff شرط الاسترجاع — نمرر حدًا لاحقًا لمحاكاة صفًا قديمًا من عملية ماتت
    const changed = store.resetStuckExecuting(new Date(Date.now() + 60_000).toISOString());
    assert.ok(changed >= 1, "العالق استرجع");
    assert.equal(store.getSchedule("sched_h2", "11").status, "pending");
    // قابل لإعادة المطالبة — at-least-once بحسب عقد main (الإعادة محسوبة بدل الفقد)
    assert.ok(store.dueSchedules(Date.now()).some((j) => j.id === "sched_h2"));
  });
});

/* ---------------- 5) المالك في الاستعلام نفسه ---------------- */
describe("القراءة بفلتر المالك في الاستعلام", () => {
  test("getMemory بمالك خاطئ → null، بمالك صحيح → الصف", () => {
    store.insertMemory({ id: "mh1", owner_id: "uA", scope: "personal", kind: "personal", content: "سر أ", source: "user", created_at: new Date().toISOString() });
    assert.ok(store.getMemory("mh1", "uA"), "المالك الصحيح يقرأ");
    assert.equal(store.getMemory("mh1", "uB"), null, "مالك آخر → null من الاستعلام نفسه");
    assert.ok(store.getMemory("mh1"), "الوضع الداخلي (بلا مالك) متاح صراحةً");
  });
  test("getNotification بمالك خاطئ → null", () => {
    store.insertNotification({ id: "nh1", to_user_id: "uA", text: "n", created_at: new Date().toISOString() });
    assert.ok(store.getNotification("nh1", "uA"));
    assert.equal(store.getNotification("nh1", "uB"), null);
  });
});

/* ---------------- 6) تعقيم استثناءات الأدوات ---------------- */
describe("استثناء الأداة: العميل يرى معرف الحادثة لا التفاصيل", () => {
  test("رسالة الاستثناء الداخلية لا تصل نتيجة التنفيذ", () => {
    const tool = registry.get("kb.write");
    const origExecute = tool.execute.bind(tool);
    tool.execute = () => { throw new Error("SQLITE_CORRUPT: /srv/yijeeb/data/agents.db secret-detail"); };
    let rec = null;
    try {
      rec = engine.execute({ tool: "kb.write", args: { op: "write", key: "k", value: "v" } }, "11");
    } finally {
      tool.execute = origExecute;
    }
    assert.equal(rec.status, "rejected");
    assert.match(rec.tool_result.error, /معرف الحادثة/);
    assert.ok(!rec.tool_result.error.includes("SQLITE_CORRUPT"), "لا تفاصيل SQL للعميل");
    assert.ok(!rec.tool_result.error.includes("secret-detail"), "لا تفاصيل مسارات للعميل");
  });
  test("الموافقة بعد استثناء: تبقى قابلة لإعادة التنفيذ داخل المهلة (سلوك موثق باختبار)", () => {
    // التدقيق طلب إثبات السلوك: استثناء الأداة يعيد rec.status=rejected والموافقة
    // تظل approved → إعادة تنفيذ ممكنة (at-least-once داخل نافذة الـ5 دقائق).
    const approval = engine.registerApproval({ tool: "kb.write", args: { op: "write", key: "appr-x", value: "v" }, summary: "s" }, "11");
    assert.ok(engine.decideApproval({ approval_id: approval.approval_id, decision: "approved", decided_by: "11" }).ok);
    const tool = registry.get("kb.write");
    const origExecute = tool.execute.bind(tool);
    tool.execute = () => { throw new Error("فشل عابر"); };
    let first = null;
    try { first = engine.executeApproved(approval.approval_id, "11"); }
    finally { tool.execute = origExecute; }
    assert.equal(first.status, "rejected");
    const appr = engine.getApproval(approval.approval_id);
    assert.equal(appr.status, "approved", "الاستثناء لا يستهلك الموافقة — إعادة المحاولة ممكنة");
    const second = engine.executeApproved(approval.approval_id, "11");
    assert.equal(second.status, "verified", "إعادة التنفيذ بعد زوال الفشل تنجح");
    assert.equal(engine.getApproval(approval.approval_id).status, "executed");
  });
});

/* ---------------- 7) الأعمدة الحساسة الجديدة مشفرة على القرص ---------------- */
describe("تغطية التشفير الجديدة: tasks.title وdocs.title وarchives.name/reason", () => {
  const dir = path.join(TMP, "data-pw-cols");
  let st2 = null;
  before(() => { st2 = new AgentStore(dir, { dbPassword: "server-db-pass-16" }); });

  test("tasks: العنوان والوصف enc1 على القرص وصريحان عبر المخزن", () => {
    st2.insertTask({ id: "tk1", owner_id: "uX", title: "سر المهمة", description: "تفاصيل سرية", assignee: "", due_date: "", created_at: new Date().toISOString() });
    const raw = new DatabaseSync(path.join(dir, "agents.db"), { readOnly: true });
    const disk = raw.prepare("SELECT * FROM tasks WHERE id = 'tk1'").get();
    assert.match(disk.title, /^enc1:/, "العنوان مشفر على القرص");
    assert.match(disk.description, /^enc1:/, "الوصف مشفر على القرص");
    raw.close();
    const row = st2.getTask("tk1", "uX");
    assert.equal(row.title, "سر المهمة");
    assert.equal(row.description, "تفاصيل سرية");
  });
  test("docs: العنوان enc1 على القرص", () => {
    st2.insertDoc({ id: "dc1", owner_id: "uX", title: "سر المستند", path: "docs/dc1.md", bytes: 3, sha256: "abc", created_at: new Date().toISOString() });
    const raw = new DatabaseSync(path.join(dir, "agents.db"), { readOnly: true });
    assert.match(raw.prepare("SELECT * FROM docs WHERE id = 'dc1'").get().title, /^enc1:/);
    raw.close();
    assert.equal(st2.listDocs("uX", 10)[0].title, "سر المستند");
  });
  test("archives: الاسم والسبب enc1 على القرص", () => {
    st2.insertArchive({ id: "ar1", owner_id: "uX", kind: "kb", ref_id: "kb1", name: "سر الأرشيف", content: "", size_bytes: 0, reason: "سبب سري", archived_by: "uX", archived_at: new Date().toISOString() });
    const raw = new DatabaseSync(path.join(dir, "agents.db"), { readOnly: true });
    const disk = raw.prepare("SELECT * FROM archives WHERE id = 'ar1'").get();
    assert.match(disk.name, /^enc1:/);
    assert.match(disk.reason, /^enc1:/);
    raw.close();
    const row = st2.listArchives("uX", 10)[0];
    assert.equal(row.name, "سر الأرشيف");
    assert.equal(row.reason, "سبب سري");
  });
  st2 && test.after?.(() => { try { st2.close(); } catch { /* */ } });
});

test.after(() => { rt.stop(); try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ } });
