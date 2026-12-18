"use strict";
/* ============================================================
   درس المراجعة 2026-12-16 (تشفير agents.db وملفات التصدير):
   غلاف شفاف فوق node:sqlite — نفس هدف SQLCipher بنفس أسلوب yijeeb.db:
   الأعمدة الحساسة (نصوص الذاكرة والمعرفة والتذكيرات والإشعارات وسجل
   التدقيق والصادرات) تُشفَّر عند الكتابة وتُفك عند القراءة تلقائيًا،
   والصفوف النصية القديمة تبقى مقروءة (توافق خلفي ببادئة enc1:).
   البحث/الفلترة كله على أعمدة غير حساسة (id/owner/status/time) —
   فلا استعلام يقارن عمودًا مشفرًا ولا ينتكس التشفير على الفهرسة.
   ============================================================ */
const SENSITIVE_COLS = new Set([
  "value",        // meta.value / kb.value
  "content",      // memories.content / archives.content
  "text",         // reminders.text / notifications.text
  "payload_json", // ledger_events.payload_json
  "args_json",    // approvals.args_json
  "action_json",  // schedules.action_json — v4-و4: النص المجدول (إشعار/ملاحظة/مهمة) كان نصًا صريحًا
]);

// INSERT INTO <table> (col, ...) VALUES (...) — استخراج قائمة الأعمدة لمواضع المعاملات
const INSERT_RE = /^\s*(INSERT|REPLACE)\s+(OR\s+\w+\s+)?INTO\s+"?(\w+)"?\s*\(([^)]*)\)/i;

function wrapDb(db, cipher) {
  if (!cipher || !cipher.enabled) return db; // وضع غير مشفر — مرور مباشر
  const basePrepare = db.prepare.bind(db);
  function encRow(row) {
    if (!row || typeof row !== "object") return row;
    let touched = false;
    const out = {};
    for (const [k, v] of Object.entries(row)) {
      if (SENSITIVE_COLS.has(k) && typeof v === "string") { out[k] = cipher.dec(v); touched = true; }
      else out[k] = v;
    }
    return touched ? out : row;
  }
  function wrappedPrepare(sql) {
    const stmt = basePrepare(sql);
    const m = INSERT_RE.exec(String(sql));
    let encIdx = null; // مواضع المعاملات الحساسة (1-أساس) من قائمة أعمدة INSERT
    if (m) {
      const cols = m[4].split(",").map((c) => c.trim().replace(/^"|"$/g, ""));
      encIdx = cols.map((c, i) => (SENSITIVE_COLS.has(c) ? i + 1 : 0)).filter(Boolean);
    }
    const origRun = stmt.run.bind(stmt);
    stmt.run = (...args) => {
      if (encIdx && encIdx.length) {
        args = args.map((v, i) => (encIdx.includes(i + 1) && typeof v === "string" ? cipher.enc(v) : v));
      }
      return origRun(...args);
    };
    const origGet = stmt.get.bind(stmt);
    stmt.get = (...args) => encRow(origGet(...args));
    const origAll = stmt.all.bind(stmt);
    stmt.all = (...args) => {
      const rows = origAll(...args);
      return Array.isArray(rows) ? rows.map(encRow) : rows;
    };
    return stmt;
  }
  return new Proxy(db, {
    get(target, prop) {
      if (prop === "prepare") return wrappedPrepare;
      const v = target[prop];
      return typeof v === "function" ? v.bind(target) : v;
    },
  });
}

module.exports = { wrapDb, SENSITIVE_COLS, INSERT_RE };
