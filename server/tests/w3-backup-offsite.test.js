"use strict";
/* ============================================================
   W3: مرآة النسخ offsite (OP-003 إكمال) + صلاحيات النسخ:
   1) backupAll بـYIJEEB_BACKUP_OFFSITE_DIR ينسخ الناتج للوسيط الثاني.
   2) الصلاحيات 0600 للملفات و0700 للمجلدات في الوجهتين.
   3) النتيجة تعلن المرآة (files/bytes) والفشل يُعلن دون إسقاط المحلي.
   4) بلا المتغير: لا مرآة (السلوك القديم سليم).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

test("المرآة offsite تنسخ القواعد والمرفقات بصلاحيات صحيحة وتعلن النتيجة", () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-offsrc-"));
  const backupDir = path.join(dataDir, "backups");
  const offsiteDir = path.join(os.tmpdir(), fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-offdst-")).slice(1) === "" ? "x" : fs.readdirSync(os.tmpdir()).pop());
  // الدليلان مستقلان — نعيد إنشاء الوجهة بشكل نظيف
  fs.rmSync(offsiteDir, { recursive: true, force: true });
  fs.mkdirSync(offsiteDir, { recursive: true });
  try {
    // قاعدة حقيقية + مجلد مرفقات
    const { DatabaseSync } = require("node:sqlite");
    const db = new DatabaseSync(path.join(dataDir, "yijeeb.db"));
    db.exec("CREATE TABLE t (a)"); db.prepare("INSERT INTO t VALUES (?)").run(1); db.close();
    fs.mkdirSync(path.join(dataDir, "uploads"), { recursive: true });
    const attId = "a".repeat(32);
    fs.writeFileSync(path.join(dataDir, "uploads", attId + ".bin"), Buffer.from("enc-attachment"));

    process.env.YIJEEB_BACKUP_OFFSITE_DIR = offsiteDir;
    delete require.cache[require.resolve("../backup.js")];
    const backup = require("../backup.js");
    const stamp = Date.now();
    const out = backup.backupAll({ dataDir, backupDir, stamp });
    assert.equal(out.ok, true, JSON.stringify(out.results || out));
    assert.ok(out.offsite && out.offsite.ok, "المرآة نجحت: " + JSON.stringify(out.offsite));
    assert.ok(out.offsite.files >= 2, "قاعدة + مرفق انسخا: " + out.offsite.files);
    // الوجهة تحوي النسخة بصلاحية 0600
    const mirrored = fs.readdirSync(offsiteDir);
    assert.ok(mirrored.some((n) => n.startsWith("yijeeb." + stamp)), "نسخة القاعدة في الوجهة");
    const upDir = mirrored.find((n) => n.startsWith("uploads." + stamp));
    assert.ok(upDir, "مجلد المرفقات في الوجهة");
    const mode = fs.statSync(path.join(offsiteDir, mirrored.find((n) => n.endsWith(".bak") && n.startsWith("yijeeb.")))).mode & 0o777;
    assert.equal(mode, 0o600, "صلاحية النسخة 0600");
    const attMode = fs.statSync(path.join(offsiteDir, upDir, attId + ".bin")).mode & 0o777;
    assert.equal(attMode, 0o600, "صلاحية المرفق المرآي 0600");
    delete process.env.YIJEEB_BACKUP_OFFSITE_DIR;
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(offsiteDir, { recursive: true, force: true });
  }
});

test("بلا متغير البيئة: لا مرآة (سلوك قديم سليم)", () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-offsrc2-"));
  const backupDir = path.join(dataDir, "backups");
  try {
    const { DatabaseSync } = require("node:sqlite");
    const db = new DatabaseSync(path.join(dataDir, "yijeeb.db"));
    db.exec("CREATE TABLE t (a)"); db.close();
    delete process.env.YIJEEB_BACKUP_OFFSITE_DIR;
    delete require.cache[require.resolve("../backup.js")];
    const backup = require("../backup.js");
    const out = backup.backupAll({ dataDir, backupDir, stamp: Date.now() });
    assert.equal(out.ok, true);
    assert.equal(out.offsite, undefined, "بلا مرآة افتراضيًا");
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
