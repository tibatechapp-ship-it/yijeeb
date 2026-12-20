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
// مراجعة 2026-12 (v4-ط1): تأكيد مزدوج — كلمة مهجأة حرفًا واحدًا كانت تشفّر القاعدة
// كاملة بمفتاح خاطئ (وبلا نسخة احتياطية = إغلاق دائم) قبل أي تأكيد من المشغّل
if (process.env.YIJEEB_DB_PASSWORD_CONFIRM !== process.env.YIJEEB_DB_PASSWORD && !process.argv.includes("--yes")) {
  console.error("خطأ: عيّن YIJEEB_DB_PASSWORD_CONFIRM بنفس القيمة (أمر لا رجعة فيه)، أو مرّر --yes صراحةً");
  process.exit(1);
}

// v4-ط1: نسخة احتياطية إلزامية قبل أول كتابة — القفل الدائم لا يُعالج لاحقًا
const fs = require("fs");
const DB_FILE = path.join(process.env.DATA_DIR, "yijeeb.db");
if (fs.existsSync(DB_FILE)) {
  const bak = DB_FILE + ".pre-encrypt-" + new Date().toISOString().replace(/[:.]/g, "-");
  fs.copyFileSync(DB_FILE, bak);
  console.log("نسخة احتياطية: " + bak);
}

const { db, atRest, close, encCtx } = require(path.join(SERVER_DIR, "db.js"));
const { isEncrypted } = require(path.join(SERVER_DIR, "db-encryption.js"));

let total = 0;
function migrate(table, idCol, fields) {
  const rows = db.prepare(`SELECT * FROM ${table}`).all();
  let changed = 0;
  for (const row of rows) {
    const sets = [];
    const vals = [];
    // W3: إعادة التشفير بسياق enc4 المشترك — ترحيل الصف القديم إلى الصيغة الجديدة
    // مباشرة (لا enc1 بلا سياق)، والسياق من خريطة db.js واحدة
    const ctx = encCtx(table, row);
    for (const f of fields) {
      const v = row[f];
      // يُشفّر فقط ما لم يكن مشفرًا مسبقًا (بلا بادئة enc1:/enc4:)
      if (typeof v === "string" && v.length && !isEncrypted(v)) {
        sets.push(`${f} = ?`);
        vals.push(atRest.enc(v, ctx ? `${ctx}:${f}` : undefined));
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
migrate("group_key_versions", "user_id", ["wrapped_key", "iv"]); // KWAEN-4 (DB-012): كان يتخطاه — ملفوفات قديمة نص صريح
migrate("users", "id", ["password_hash", "totp_secret"]); // KWAEN-4 (DB-012): سر 2FA كان يُترك نصًا صريحًا
console.log(`انتهى — ${total} صفًا أُعيد تشفيره. التحقق النهائي…`);

// v4-ط1: تحقق كامل لا عيّنة — كل قيمة في كل الجداول المُرحَّلة تُفك ويُختبر
// (عيّنة 5 صفوف كانت تعلن «التحقق نجح» مع صفوف تالفة في بقية الجداول)
let failed = 0;
for (const [table, fields] of [
  ["messages", ["ciphertext", "iv"]],
  ["stories", ["ciphertext", "iv"]],
  ["story_keys", ["wrapped_key", "iv"]],
  ["key_backups", ["ciphertext", "iv"]],
  ["group_keys", ["wrapped_key", "iv"]],
  ["group_key_versions", ["wrapped_key", "iv"]],
  ["users", ["password_hash", "totp_secret"]],
]) {
  const rows = db.prepare(`SELECT * FROM ${table}`).all();
  for (const r of rows) {
    const ctx = encCtx(table, r);
    for (const f of fields) {
      if (typeof r[f] === "string" && r[f].length) {
        try { atRest.dec(r[f], ctx ? `${ctx}:${f}` : undefined); }
        catch { failed++; console.error(`  قيمة لا تُقرأ: ${table}.${f} (id=${r.id ?? "?"})`); }
      }
    }
  }
}
if (failed) {
  console.error(`فشل التحقق — ${failed} قيمة لا تُقرأ بالمفتاح الحالي. أوقف التشغيل واستعد النسخة الاحتياطية.`);
  process.exit(1);
}
console.log("التحقق نجح — كل القيم في كل الجداول تُقرأ بالمفتاح الحالي.");
close();
