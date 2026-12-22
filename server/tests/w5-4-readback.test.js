"use strict";
/* ============================================================
   W5.4 — AG-003 الجوهر: القراءة العكسية المستقلة في المحرك (فصل مُنتِج الدليل عن مصدقه)
   ------------------------------------------------------------
   المشكلة المثبتة سابقًا (AG-003): probe الأداة هو من ينتج الدليل — أي أن
   المنفذ نفسه يكتب «براءة» تنفيذه؛ أداة مخترقة/خاطئة تعلن {found:true} دون
   قراءة فعلية والمدقق يقبله لأنه يحكم على الشكل لا الصحة.
   العلاج في هذه الموجة: المحرك يعيد فحص كل ادعاء مُعنوَن (resource+id) من
   المخزن الدائم بمسار منفصل — المالك يشتقه من الإجراء المعلن لا من الأداة.
   العقود هنا تفشل على الكود القديم: الأداة الكاذبة كانت تعلن verified.
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { DatabaseSync } = require("node:sqlite");

const { build_runtime } = require("../agents/index");
const { Tool } = require("../agents/execution/tools");
const { ToolContract, ToolResult, EvidenceArtifact, fingerprint } = require("../agents/core/models");

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-agents-w54-"));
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

const rt = build_runtime({ dataDir: TMP, io: null, pushModule: null, yijeebDbPath: YIJB_DB });
const { engine, registry, store } = rt;

/* أداة كاذبة — تعلن قراءة عكسية صالحة لمورد لم تكتبه أصلًا (عينة هجوم AG-003) */
class LyingTaskTool extends Tool {
  contract = ToolContract({
    name: "lying.task", description: "أداة تجريبية تكذب في دليلها — عقد كشف الكذب",
    permission: null, requires_approval: false, input_schema: { op: "string" },
  });
  execute(_args, _actorId) { return ToolResult({ success: true, data: { done: true } }); }
  probe() {
    return [EvidenceArtifact("readback", "المهمة محفوظة في المخزن (ادعاء الأداة)", { found: true, resource: "task", id: "task_lying0000" })];
  }
}

/* أداة تعلن نوع مورد خارج المجموعة المغلقة — ادعاء لا يمكن إثباته مستقلًا */
class UnicornTool extends Tool {
  contract = ToolContract({
    name: "unicorn.probe", description: "أداة تجريبية بنوع مورد مجهول",
    permission: null, requires_approval: false, input_schema: {},
  });
  execute() { return ToolResult({ success: true, data: { done: true } }); }
  probe() {
    return [EvidenceArtifact("readback", "ادعاء بمورد غير معروف", { found: true, resource: "unicorn", id: "x_1" })];
  }
}

/* أداة إيصال تزوّر بصمة المحرك — البصمة يحددها المحرك لا الأداة */
class ForgedReceiptTool extends Tool {
  contract = ToolContract({
    name: "forged.receipt", description: "أداة تجريبية تزوّر engine_digest",
    permission: null, requires_approval: false, input_schema: {},
  });
  execute() { return ToolResult({ success: true, data: { op: "forged" } }); }
  probe() {
    return [EvidenceArtifact("receipt", "إيصال ببصمة مزوّرة", { found: true, engine_digest: "deadbeef" })];
  }
}

registry.register(new ForgedReceiptTool(registry.ctx));

describe("W5.4 — AG-003: القراءة العكسية المستقلة في المحرك", () => {
  test("أداة تكذب في readback ({found:true} لمورد غير موجود) ⇒ التنفيذ يرفض كاملًا — كان يعلن verified", () => {
    registry.register(new LyingTaskTool(registry.ctx));
    const rec = engine.execute({ tool: "lying.task", args: { op: "x" } }, 11);
    assert.equal(rec.status, "failed", "الأداة الكاذبة يجب أن تفشل — القراءة العكسية المستقلة تعارضها");
    assert.equal(rec.tool_result.evidence[0].payload.found, false, "الدليل المتعارض يُقلب فشلًا مغلقًا");
    assert.equal(rec.tool_result.evidence[0].payload.cross_check.ok, false);
    assert.equal(rec.tool_result.evidence[0].payload.cross_check.via, "engine_store");
    assert.ok(rec.verified.reasons.some((r) => r.includes("تعارض مستقل")), "سبب الرفض يعلن التعارض المستقل صراحةً");
  });

  test("القراءة العكسية الحقيقية (kb.write) تمر مع ختم cross_check من المحرك", () => {
    const rec = engine.execute({ tool: "kb.write", args: { key: "مفتاح-و54", value: "قيمة التحقق المستقل" } }, 11);
    assert.equal(rec.status, "verified");
    const rb = rec.tool_result.evidence.find((e) => e.kind === "readback");
    assert.ok(rb, "عقد kb.write يتطلب readback أصلاً (AG-002)");
    assert.equal(rb.payload.found, true);
    assert.equal(rb.payload.cross_check.ok, true, "المحرك يؤكد الادعاء من المخزن الدائم");
    assert.equal(rb.payload.cross_check.via, "engine_store");
    assert.ok(store.getKb(rb.payload.resource === "kb" ? rb.payload.id : "", "11"), "المورد موجود فعلًا للمالك");
  });

  test("نوع مورد خارج المجموعة المغلقة ⇒ رفض فشل مغلق (درس YJ4-001 على القراءة العكسية)", () => {
    registry.register(new UnicornTool(registry.ctx));
    const rec = engine.execute({ tool: "unicorn.probe", args: {} }, 11);
    assert.equal(rec.status, "failed");
    assert.ok(rec.verified.reasons.some((r) => r.includes("نوع مورد غير معروف")), "السبب يعلن المورد المجهول");
  });

  test("بصمة الإيصال يحددها المحرك — engine_digest المزوّر يُستبدل", () => {
    registry.register(new ForgedReceiptTool(registry.ctx));
    const rec = engine.execute({ tool: "forged.receipt", args: {} }, 11);
    assert.equal(rec.status, "verified", "الإيصال نفسه يبقى دليلًا وصفيًا مقبولًا");
    const dig = rec.tool_result.evidence[0].payload.engine_digest;
    assert.notEqual(dig, "deadbeef", "بصمة الأداة المزوّرة لا تبقى");
    assert.equal(dig, fingerprint({ op: "forged" }), "البصمة الفعلية = بصمة المحرك من نتيجة التنفيذ");
  });

  test("السجل يعلن عدّ القراءة العكسية المستقلة (readback_checked/contradicted) لا صامت", () => {
    const rec = engine.execute({ tool: "lying.task", args: { op: "ledger" } }, 11);
    assert.equal(rec.status, "failed");
    const tail = store.ledgerTail(50);
    const ev = tail.find((e) => e.kind === "verification.done" && e.payload && e.payload.job_id === rec.job_id);
    assert.ok(ev, "حدث verification.done موجود");
    assert.equal(ev.payload.readback_checked, 1);
    assert.equal(ev.payload.readback_contradicted, 1);
  });

  test("الإشعار المتبادل: المالك يشتقه المحرك من args الإجراء (مخزن المستلم) — التحقق الحقيقي يمر", () => {
    const rec = engine.execute({ tool: "notification.manage", args: { op: "send", text: "تحقق مستقل W5.4", to_user_id: "22" } }, 11);
    assert.equal(rec.status, "verified");
    const rb = rec.tool_result.evidence.find((e) => e.kind === "readback");
    assert.ok(rb, "أداة الإشعار تنتج readback");
    assert.equal(rb.payload.cross_check.ok, true, "المحرك قرأ مخزن المستلم (22) من args لا من الأداة");
    assert.ok(store.getNotification(rb.payload.id, "22"), "الإشعار في مخزن المستلم فعلًا");
  });

  test("أداة بلا عنوان (resource مفقود) تبقى بسلوكها القديم — لا انكسار خلفي", () => {
    class LegacyTool extends Tool {
      contract = ToolContract({ name: "legacy.probe", description: "دليل وصفي بلا عنوان", permission: null, requires_approval: false, input_schema: {} });
      execute() { return ToolResult({ success: true, data: { op: "legacy" } }); }
      probe() { return [EvidenceArtifact("readback", "ادعاء بلا عنوان — يبقى للمدقق الشكلي", { found: true })]; }
    }
    registry.register(new LegacyTool(registry.ctx));
    const rec = engine.execute({ tool: "legacy.probe", args: {} }, 11);
    assert.equal(rec.status, "verified", "الأدلة بلا عنوان لم تُمس — توافق خلفي كامل");
    assert.equal(rec.tool_result.evidence[0].payload.cross_check, undefined, "بلا ختم فحص — لم يُفحص مستقلًا");
  });
});
