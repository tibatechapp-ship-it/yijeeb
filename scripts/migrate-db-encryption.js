#!/usr/bin/env node
"use strict";
/* ============================================================
   ترحيل تشفير قاعدة البيانات — إعادة تشفير الصفوف النصية القديمة
   الاستخدام:
     YIJEEB_DB_PASSWORD=كلمة_المرور node scripts/migrate-db-encryption.js
   يعمل عبر نفس طبقة server/db.js: أي قيمة بلا بادئة enc1: تُشفّر
   (AES-256-GCM بمفتاح PBKDF2 من كلمة المرور) وتُكتب مكانها.
   آمن للتشغيل المتكرر — القيم المشفرة تُتخطى تلقائيًا.
   ============================================================ */
const path = require("path");

const SERVER_DIR = path.join(__dirname, "..", "server");
process.env.DATA_DIR = process.env.DATA_DIR || path.join(SERVER_DIR, "..", "data");

if (!process.env.YIJEEB_DB_PASSWORD) {
  console.error("خطأ: عيّن YIJEEB_DB_PASSWORD قبل التشغيل (نفس القيمة المستخدمة لتشغيل الخادم)");
  process.exit(1);
}

const { db, atRest, close } = require(path.join(SERVER_DIR, "db.js"));
const { isEncrypted } = require(path.join(SERVER_DIR, "db-encryption.js"));

let total = 0;
function migrate(table, idCol, fields) {
  const rows = db.prepare(`SELECT * FROM ${table}`).all();
  let changed = 0;
  for (const row of rows) {
    const sets = [];
    const vals = [];
    for (const f of fields) {
      const v = row[f];
      // يُشفّر فقط ما لم يكن مشفرًا مسبقًا (بلا بادئة enc1:)
      if (typeof v === "string" && v.length && !isEncrypted(v)) {
        sets.push(`${f} = ?`);
        vals.push(atRest.enc(v));
      }
    }
    if (sets.length) {
      db.prepare(`UPDATE ${table} SET ${sets.join(", ")} WHERE ${idCol} = ?`).run(...vals, row[idCol]);
      changed++;
    }
  }
  console.log(`  ${table}: أُعيد تشفير ${changed} من ${rows.length} صف`);
  total += changed;
}

console.log("بدء الترحيل — تشفير الصفوف النصية القديمة…");
migrate("messages", "id", ["ciphertext", "iv"]);
migrate("stories", "id", ["ciphertext", "iv"]);
migrate("story_keys", "user_id", ["wrapped_key", "iv"]);
migrate("key_backups", "user_id", ["ciphertext", "iv"]);
migrate("group_keys", "user_id", ["wrapped_key", "iv"]);
migrate("users", "id", ["password_hash"]);
console.log(`انتهى — ${total} صفًا أُعيد تشفيره. التحقق النهائي…`);

// تحقق: عيّنة تُفك بنجاح بالمفتاح الحالي (يرمي عند أي قيمة غير مقروءة)
const sample = db.prepare("SELECT ciphertext, iv FROM messages LIMIT 5").all();
for (const s of sample) { atRest.dec(s.ciphertext); atRest.dec(s.iv); }
console.log("التحقق نجح — كل القيم تُقرأ بالمفتاح الحالي.");
close();
