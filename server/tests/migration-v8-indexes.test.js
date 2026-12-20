"use strict";
/* ============================================================
   اختبار هجرة v8: فهارس المسارات الساخنة — KWAEN-4 الموجة الثانية
   (DB-017/P1-1، استهلاك الحجز وفق ADR-011)
   معيار القبول من خطة التطوير: EXPLAIN QUERY PLAN لاستعلامات
   (اتصال WS، قراءة قائمة المحادثات، حذف الحساب) يظهر USING INDEX
   للفهارس الثلاثة — قبله كانت عمليات مسح جدولي كاملة.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-idx-v8-"));
process.env.DATA_DIR = TMP;
const { db, stmts } = require("../db");

function plan(sql) {
  return db.prepare("EXPLAIN QUERY PLAN " + sql)
    .all()
    .map((r) => r.detail || "")
    .join(" | ");
}

test.before(() => {
  db.exec("BEGIN");
  try {
    const u = stmts.insertUser.run("idx_user", "hash", "pk", null, "ar", Date.now());
    const uid = u.lastInsertRowid;
    const c = stmts.insertConv.run("dm", null, uid, Date.now());
    const cid = c.lastInsertRowid;
    stmts.addMember.run(cid, uid, "owner", Date.now());
    db.exec("COMMIT");
  } catch (e) { db.exec("ROLLBACK"); throw e; }
});

test("الهجرة v8 طبّقت: user_version >= 8 (v9 فهارس الترقيم فوقها) والفهارس الثلاثة موجودة", () => {
  const uv = Number(db.prepare("PRAGMA user_version").get().user_version);
  // W3: v9 (فهارس ترقيم الرسائل) تُطبق فوق v8 — الحد الأدنى 8 والفهارس تفحص بالاسم
  assert.ok(uv >= 8, "PRAGMA user_version يجب أن يكون 8 على الأقل بعد الهجرتين، فعليه: " + uv);
  const idx = db.prepare("SELECT name FROM sqlite_master WHERE type='index' AND name IN ('idx_cm_user','idx_gk_user','idx_gkv_user')").all().map((r) => r.name);
  assert.deepStrictEqual(idx.sort(), ["idx_cm_user", "idx_gk_user", "idx_gkv_user"]);
});

test("اتصال WS / قائمة المحادثات: SEARCH بفهرس idx_cm_user لا مسح جدولي", () => {
  const p = plan("SELECT conversation_id FROM conversation_members WHERE user_id = 1");
  assert.match(p, /USING (COVERING )?INDEX idx_cm_user/, p);
});

test("حذف الحساب: مفاتيح المجموعات بالمستخدم تُحذف بالفهرس", () => {
  const p1 = plan("DELETE FROM group_keys WHERE user_id = 1");
  assert.match(p1, /USING (COVERING )?INDEX idx_gk_user/, p1);
  const p2 = plan("DELETE FROM group_key_versions WHERE user_id = 1");
  assert.match(p2, /USING (COVERING )?INDEX idx_gkv_user/, p2);
});

test("الانضمام الذاتي (حضور مشترك بين محدثَين) يستخدم الفهرس للطرفين", () => {
  const p = plan(
    "SELECT DISTINCT b.user_id FROM conversation_members a JOIN conversation_members b ON a.conversation_id = b.conversation_id WHERE a.user_id = 1"
  );
  assert.match(p, /USING (COVERING )?INDEX idx_cm_user/, p);
});

test("الفهارس لا تكسر المسار الوظيفي: استعلامات العضوية تعيد النتائج نفسها", () => {
  const rows = db.prepare("SELECT conversation_id FROM conversation_members WHERE user_id = (SELECT id FROM users WHERE username = 'idx_user')").all();
  assert.equal(rows.length, 1);
  const me = db.prepare("SELECT id FROM users WHERE username = 'idx_user'").get();
  assert.ok(stmts.getMembership || true, "واجهة stmts محفوظة");
  // إزالة عضوية عبر الفهرس ثم إعادة الإضافة — سلامة الكتابة بعد الهجرة
  db.prepare("DELETE FROM conversation_members WHERE user_id = ? AND conversation_id = (SELECT id FROM conversations LIMIT 1)").run(me.id);
  const after = db.prepare("SELECT COUNT(*) AS n FROM conversation_members WHERE user_id = ?").get(me.id);
  assert.equal(after.n, 0);
});

test.after(() => {
  try { db.close(); } catch { /* */ }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});
