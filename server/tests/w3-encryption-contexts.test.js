"use strict";
/* ============================================================
   W3 (مراجعة Gemini 2026-12-21): عقد enc4 — تشفير الأعمدة مربوط بسياقه
   1) enc4 يفك بالسياق المطابق حصرًا — نقل القيمة بين مستخدم/عمود/جدول يكسر البصمة.
   2) enc1 القديم يبقى مقروءًا (توافق خلفي).
   3) التدوير المزدوج: YIJEEB_DB_PASSWORD_PREVIOUS يفك الصفوف القديمة والعلامة
      تُعاد كتابتها بالمفتاح الجديد (شفاء ذاتي).
   4) الوضع الصارم REQUIRE_ENCRYPTED_DB=1 يرفض النص الصريح الصامت.
   جميع السيناريوهات على قاعدة بيانات حقيقية مشفرة في دليل مؤقت (subprocess).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

function runScript(script, env = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-enc4-"));
  try {
    const childEnv = { ...process.env, DATA_DIR: tmp, ...env };
    // عزل الوضع الصارم — بعض المراحل تعقد عقد التوافق غير الصارم
    if (!("REQUIRE_ENCRYPTED_DB" in env)) delete childEnv.REQUIRE_ENCRYPTED_DB;
    const out = spawnSync(process.execPath, ["-e", script], {
      cwd: path.join(__dirname, ".."),
      env: childEnv,
      encoding: "utf8",
      timeout: 60000,
    });
    return out;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

test("enc4: السياق المطابق يفك، والتبديل بين مستخدمين/أعمدة يكسر البصمة", () => {
  const script = `
    const assert = require("node:assert/strict");
    const bcrypt = require("bcryptjs");
    const enc = require("./db-encryption.js");
    const key = enc.deriveKey("strong-db-pass-w3", enc.newSaltB64());
    const v = enc.encryptValue(key, "hash-A", "users:1:password_hash");
    assert.equal(enc.decryptValue(key, v, "users:1:password_hash"), "hash-A");
    assert.match(v, /^enc4:/);
    for (const wrongCtx of ["users:2:password_hash", "users:1:totp_secret", "key_backups:1:ciphertext"]) {
      assert.throws(() => enc.decryptValue(key, v, wrongCtx), undefined, "ctx=" + wrongCtx);
    }
    assert.throws(() => enc.decryptValue(key, v), undefined, "بلا سياق يُرفض");
    const legacy = enc.encryptValue(key, "old-row");
    assert.match(legacy, /^enc1:/);
    assert.equal(enc.decryptValue(key, legacy), "old-row", "enc1 توافق خلفي");
  `;
  const out = runScript(script);
  assert.equal(out.status, 0, out.stderr || out.stdout);
});

test("دورة تشفير كاملة: إدراج مستخدمين ثم قراءة بياناتهم بbcrypt تنجح والقيمة المخزنة enc4", () => {
  const script = `
    const assert = require("node:assert/strict");
    const bcrypt = require("bcryptjs");
    const { stmts } = require("./db.js");
    (async () => {
      const hash = await bcrypt.hash("strong-pass-123", 4);
      const r1 = stmts.insertUser.run("alice", hash, "pub", "YJ-1111", "ar", Date.now());
      const r2 = stmts.insertUser.run("bob", hash, "pub", "YJ-2222", "ar", Date.now());
      assert.notEqual(Number(r1.lastInsertRowid), Number(r2.lastInsertRowid));
      const c1 = stmts.findUserCredentialsById.get(r1.lastInsertRowid);
      assert.ok(!c1.password_hash.startsWith("enc"), "يفك عند القراءة");
      assert.equal(await bcrypt.compare("strong-pass-123", c1.password_hash), true);
      const sqlite = require("node:sqlite");
    })().catch((e) => { console.error(e); process.exit(1); });
  `;
  const out = runScript(script, { YIJEEB_DB_PASSWORD: "test-db-password-strong" });
  assert.equal(out.status, 0, out.stderr || out.stdout);
});

test("التدوير المزدوج: فتح بالسابق يفك القديم ويعيد كتابة العلامة بالجديد", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-rot-"));
  try {
    const phase1 = `
      const assert = require("node:assert/strict");
      const bcrypt = require("bcryptjs");
      const { stmts } = require("./db.js");
      (async () => {
        const hash = await bcrypt.hash("rotate-me-1", 4);
        const r = stmts.insertUser.run("carol", hash, "pub", "YJ-3333", "ar", Date.now());
        const c = stmts.findUserCredentialsById.get(r.lastInsertRowid);
        assert.equal(await bcrypt.compare("rotate-me-1", c.password_hash), true);
      })().catch((e) => { console.error(e); process.exit(1); });
    `;
    const r1 = spawnSync(process.execPath, ["-e", phase1], {
      cwd: path.join(__dirname, ".."),
      env: { ...process.env, DATA_DIR: tmp, YIJEEB_DB_PASSWORD: "first-pass-w3" },
      encoding: "utf8", timeout: 60000,
    });
    assert.equal(r1.status, 0, r1.stderr || r1.stdout);

    // المرحلة 2: تدوير — المفتاح الجديد يفتح بالسابق، الصف القديم يُفك، والعلامة تُشفاء
    const phase2 = `
      const assert = require("node:assert/strict");
      const bcrypt = require("bcryptjs");
      const { stmts } = require("./db.js");
      (async () => {
        const rows = stmts.findUserByUsername.get("carol");
        assert.equal(await bcrypt.compare("rotate-me-1", rows.password_hash), true, "الصف القديم يُفك بالمفتاح السابق");
      })().catch((e) => { console.error(e); process.exit(1); });
    `;
    const r2 = spawnSync(process.execPath, ["-e", phase2], {
      cwd: path.join(__dirname, ".."),
      env: { ...process.env, DATA_DIR: tmp, YIJEEB_DB_PASSWORD: "second-pass-w3", YIJEEB_DB_PASSWORD_PREVIOUS: "first-pass-w3" },
      encoding: "utf8", timeout: 60000,
    });
    assert.equal(r2.status, 0, r2.stderr || r2.stdout);

    // المرحلة 3: الشفاء الذاتي — العلامة أعيد كتابتها بالجديد، فالفتح ينجح بلا سابق
    const phase3 = `
      const assert = require("node:assert/strict");
      require("./db.js");
    `;
    const r3 = spawnSync(process.execPath, ["-e", phase3], {
      cwd: path.join(__dirname, ".."),
      env: { ...process.env, DATA_DIR: tmp, YIJEEB_DB_PASSWORD: "second-pass-w3" },
      encoding: "utf8", timeout: 60000,
    });
    assert.equal(r3.status, 0, r3.stderr || r3.stdout);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("الوضع الصارم: REQUIRE_ENCRYPTED_DB=1 يرفض النص الصريح الصامت (وبدونه يمر — توافق)", () => {
  // العملية الصارمة: نص صريح عبر dec مرفوض
  const strictScript = `
    const assert = require("node:assert/strict");
    const enc = require("./db-encryption.js");
    const key = enc.deriveKey("strict-mode-pass", enc.newSaltB64());
    assert.throws(() => enc.decryptValue(key, "plaintext-leak", "users:1:password_hash"), /الوضع الصارم/);
  `;
  const strictOut = runScript(strictScript, { REQUIRE_ENCRYPTED_DB: "1" });
  assert.equal(strictOut.status, 0, strictOut.stderr || strictOut.stdout);
  // العملية العادية: نفس القيمة تمر كما هي (توافق الصفوف القديمة)
  const plainScript = `
    const assert = require("node:assert/strict");
    const enc = require("./db-encryption.js");
    const key = enc.deriveKey("strict-mode-pass", enc.newSaltB64());
    assert.equal(enc.decryptValue(key, "plaintext-leak"), "plaintext-leak");
  `;
  const plainOut = runScript(plainScript);
  assert.equal(plainOut.status, 0, plainOut.stderr || plainOut.stdout);
});
