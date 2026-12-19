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
  // تدقيق التقرير الخارجي (P1→P2): فجوات تغطية كان تركها صريحة خارج الغلاف:
  "title",        // tasks.title / docs.title
  "description",  // tasks.description
  "name",         // archives.name
  "reason",       // archives.reason
]);

// INSERT INTO <table> (col, ...) VALUES (...) و UPDATE <table> SET col = ? —
// P1 (مراجعة 2026-12-20): كان الغلاف يغطي INSERT فقط ويفترض تطابقًا ترتيبيًا 1:1 بين
// الأعمدة ومواضع ?؛ أي قيمة ثابتة قبل عمود حساس كانت تشفر العمود الخطأ بصمت،
// وUPDATE كان يكتب نصًا صريحًا في عمود حساس. الحساب الآن بمواضع ? الفعلية مع
// تجاهل النصوص الثابتة، وUPDATE ... SET مدعوم.
const INSERT_RE = /^\s*(?:INSERT|REPLACE)\s+(?:OR\s+\w+\s+)?INTO\s+"?(\w+)"?\s*\(([^)]*)\)\s*VALUES\s*\(([^;]*)\)/i;
const UPDATE_SET_RE = /^\s*UPDATE\s+"?(\w+)"?\s+SET\s+([\s\S]+?)(?:\s+WHERE\b|$)/i;

// تقسيم قائمة أعمدة/قيم/تعيينات مع احترام النصوص المحاطة بـ '...'
function splitSqlList(segment) {
  const out = [];
  let cur = "", inStr = false, depth = 0;
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i];
    if (ch === "'") {
      cur += ch;
      if (inStr && segment[i + 1] === "'") { cur += "'"; i++; }
      else inStr = !inStr;
      continue;
    }
    if (!inStr) {
      if (ch === "(") depth++;
      else if (ch === ")") {
        if (depth === 0) { out.push(cur.trim()); return out; }
        depth--;
      } else if (ch === "," && depth === 0) {
        out.push(cur.trim()); cur = ""; continue;
      }
    }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

// مواضع المعاملات الحساسة (0-أساس) من SQL نفسه — علامات ? داخل نصوص ثابتة لا تُحسب
function sensitiveParamPositions(sql) {
  const positions = new Set();
  const ins = INSERT_RE.exec(sql);
  if (ins) {
    const cols = splitSqlList(ins[2]).map((c) => c.replace(/^"|"$/g, ""));
    const vals = splitSqlList(ins[3]);
    let pIdx = 0;
    for (let i = 0; i < Math.min(cols.length, vals.length); i++) {
      const expr = vals[i];
      if (expr === "?") {
        if (SENSITIVE_COLS.has(cols[i])) positions.add(pIdx);
        pIdx++;
      } else {
        const stripped = expr.replace(/'(?:''|[^'])*'/g, "");
        pIdx += (stripped.match(/\?/g) || []).length;
      }
    }
    return positions;
  }
  const upd = UPDATE_SET_RE.exec(sql);
  if (upd) {
    const assigns = splitSqlList(upd[2]);
    let pIdx = 0;
    for (const a of assigns) {
      const eq = a.indexOf("=");
      if (eq < 0) continue;
      const col = a.slice(0, eq).trim().replace(/^"|"$/g, "");
      const expr = a.slice(eq + 1).trim();
      if (expr === "?") {
        if (SENSITIVE_COLS.has(col)) positions.add(pIdx);
        pIdx++;
      } else {
        const stripped = expr.replace(/'(?:''|[^'])*'/g, "");
        pIdx += (stripped.match(/\?/g) || []).length;
      }
    }
  }
  return positions;
}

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
    const encPos = sensitiveParamPositions(String(sql));
    const origRun = stmt.run.bind(stmt);
    stmt.run = (...args) => {
      if (encPos.size) {
        args = args.map((v, i) => (encPos.has(i) && typeof v === "string" ? cipher.enc(v) : v));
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
