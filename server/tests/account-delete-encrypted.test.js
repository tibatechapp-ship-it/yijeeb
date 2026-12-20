"use strict";
/* P0 (مراجعة 2026-12-20): حذف الحساب يعمل مع تشفير قاعدة البيانات أثناء السكون.
   كان stmts.findUserCredentialsById يعيد "enc1:..." إلى bcrypt.compare فيفشل
   DELETE /api/account دائمًا في الوضع المشفر، وanonymizeUser كان يكتب تجزئة
   صريحة في عمود مشفر. الاختبار يجري في عملية منفصلة بـYIJEEB_DB_PASSWORD فتُشتق
   المفاتيح فعليًا — فأي استعلام حساس غير مغلف مستقبلًا يفشل هنا قبل الدمج. */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const SCRIPT = `
  const assert = require("node:assert/strict");
  const bcrypt = require("bcryptjs");
  const { stmts } = require("./db");
  (async () => {
    const hash = await bcrypt.hash("strong-pass-123", 4);
    const r = stmts.insertUser.run("encuser", hash, "pub", "YJ-1111-2222-3333", "ar", Date.now());
    const uid = r.lastInsertRowid;
    // 1) القراءة المحمية: password_hash يصل مفكوكًا لا بنص enc1
    const creds = stmts.findUserCredentialsById.get(uid);
    assert.ok(creds && !String(creds.password_hash).startsWith("enc1:"), "password_hash يجب أن يُفك عند القراءة");
    assert.equal(await bcrypt.compare("strong-pass-123", creds.password_hash), true);
    // 2) الكتابة المحمية: anonymizeUser يشفر التجزئة ثم تُفك عند القراءة
    stmts.anonymizeUser.run("deleted_encuser", hash, uid);
    const after = stmts.findUserByUsername.get("deleted_encuser");
    assert.ok(after && !String(after.password_hash).startsWith("enc1:"), "التجزئة المخزنة تُفك عند القراءة");
    assert.equal(await bcrypt.compare("strong-pass-123", after.password_hash), true);
    console.log("ENC-DELETE-OK");
  })().catch((e) => { console.error(e); process.exit(1); });
`;

test("حذف الحساب يعمل مع YIJEEB_DB_PASSWORD مفعّلًا (الاستعلامان مغلفان)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-enc-del-"));
  try {
    const out = spawnSync(process.execPath, ["-e", SCRIPT], {
      cwd: path.join(__dirname, ".."),
      env: { ...process.env, DATA_DIR: tmp, YIJEEB_DB_PASSWORD: "test-db-password-strong", AGENTS_ENABLED: "0" },
      encoding: "utf8",
      timeout: 60000,
    });
    assert.equal(out.status, 0, out.stderr || out.stdout);
    assert.ok(out.stdout.includes("ENC-DELETE-OK"), out.stdout);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
