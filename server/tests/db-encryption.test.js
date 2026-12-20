"use strict";
/* ============================================================
   اختبارات التقنية 1: تشفير قاعدة البيانات أثناء السكون
   node:test — صفر اعتماديات. دورات الحياة تُنفَّذ في عمليات فرعية
   معزولة (كل سيناريو process مستقل) لمحاكاة فتح/إغلاق حقيقي.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");

const ENC = require("../db-encryption");

/* ============ 1) وحدة الاشتقاق والتشفير ============ */
test("الاشتقاق: PBKDF2-SHA256 600k حتمي — نفس الملح+كلمة المرور = نفس المفتاح", () => {
  const salt = ENC.newSaltB64();
  const k1 = ENC.deriveKey("pass-1234", salt);
  const k2 = ENC.deriveKey("pass-1234", salt);
  const k3 = ENC.deriveKey("pass-1234", ENC.newSaltB64());
  assert.equal(k1.length, 32);
  assert.deepEqual(k1, k2);
  assert.ok(!k1.equals(k3), "ملح مختلف → مفتاح مختلف");
});

test("الاشتقاق: رفض كلمة مرور قصيرة وملح غير صالح", () => {
  assert.throws(() => ENC.deriveKey("abc", ENC.newSaltB64()));
  assert.throws(() => ENC.deriveKey(null, ENC.newSaltB64()));
  assert.throws(() => ENC.deriveKey("pass-1234", "QUJD")); // 3 بايت فقط
});

test("تشفير/فك: دورة كاملة — الصيغة enc1:iv:ct:tag", () => {
  const key = ENC.deriveKey("pass-1234", ENC.newSaltB64());
  const stored = ENC.encryptValue(key, "نص عربي سري TOPSECRET-42");
  assert.ok(stored.startsWith("enc1:"));
  assert.equal(stored.split(":").length, 4);
  assert.equal(ENC.decryptValue(key, stored), "نص عربي سري TOPSECRET-42");
});

test("تشفير: قيمتان متطابقتان تُنتجان مخزنين مختلفين (IV عشوائي)", () => {
  const key = ENC.deriveKey("pass-1234", ENC.newSaltB64());
  const a = ENC.encryptValue(key, "same");
  const b = ENC.encryptValue(key, "same");
  assert.notEqual(a, b);
  assert.equal(ENC.decryptValue(key, a), ENC.decryptValue(key, b));
});

test("تشفير: عبث بالبيانات أو المفتاح الخاطئ → فشل صريح", () => {
  const key = ENC.deriveKey("pass-1234", ENC.newSaltB64());
  const other = ENC.deriveKey("other-pass", ENC.newSaltB64());
  const stored = ENC.encryptValue(key, "secret");
  assert.throws(() => ENC.decryptValue(other, stored));
  const parts = stored.split(":");
  const tampered = [parts[0], parts[1], Buffer.from("tampered!").toString("base64url"), parts[3]].join(":");
  assert.throws(() => ENC.decryptValue(key, tampered));
});

test("توافق: النص القديم بلا بادئة يُعاد كما هو، والمرور المباشر لا يشفر", () => {
  // W3: العقد هنا هو السلوك غير الصارم — تُمسح العلامة مؤقتًا وتُستعاد
  // (القراءة ديناميكية من البيئة، فالعملية المشفرة في CI لا تكسر هذا العقد)
  const hadStrict = "REQUIRE_ENCRYPTED_DB" in process.env;
  const savedStrict = process.env.REQUIRE_ENCRYPTED_DB;
  process.env.REQUIRE_ENCRYPTED_DB = "0";
  try {
    strictBody();
  } finally {
    if (hadStrict) process.env.REQUIRE_ENCRYPTED_DB = savedStrict;
    else delete process.env.REQUIRE_ENCRYPTED_DB;
  }
});

function strictBody() {
  const key = ENC.deriveKey("pass-1234", ENC.newSaltB64());
  assert.equal(ENC.decryptValue(key, "$2a$10$plainlegacy"), "$2a$10$plainlegacy");
  assert.equal(ENC.passthrough.enc("x"), "x");
  assert.equal(ENC.passthrough.dec("x"), "x");
  assert.equal(ENC.passthrough.enabled, false);
  assert.equal(ENC.isEncrypted("enc1:abc"), true);
  assert.equal(ENC.isEncrypted("plain"), false);
}

/* ============ 2) دورات حياة قاعدة البيانات (عمليات فرعية) ============ */
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-dbenc-test-"));
const SERVER_DIR = path.join(__dirname, "..");

function scenario(name, code) {
  const file = path.join(TMP, name + ".js");
  fs.writeFileSync(file, code);
  return file;
}

function runScenario(file, env = {}) {
  try {
    // P0 (مراجعة 2026-12-20): عزل السيناريو عن البيئة الموروثة — تشغيل الحزمة كاملة
    // بـYIJEEB_DB_PASSWORD (الممارسة المعتمدة من المراجعة الخارجية) كان يسرق كلمة
    // المرور إلى سيناريوهات تختبر وضع النص الصريح أو رفض الفتح الناقص
    const childEnv = { ...process.env, ...env };
    if (!("YIJEEB_DB_PASSWORD" in env)) delete childEnv.YIJEEB_DB_PASSWORD;
    // W3: نفس العزل للوضع الصارم — السيناريوهات هنا تعقد عقود التوافق غير الصارم
    if (!("REQUIRE_ENCRYPTED_DB" in env)) delete childEnv.REQUIRE_ENCRYPTED_DB;
    const out = execFileSync(process.execPath, [file], {
      env: childEnv,
      encoding: "utf8",
      timeout: 60000,
    });
    return { ok: true, out };
  } catch (e) {
    return { ok: false, out: (e.stdout || "") + (e.stderr || "") };
  }
}

const DATA = path.join(TMP, "data");

test("وضع النص الصريح (بلا كلمة مرور): يعمل كما كان — توافق خلفي", () => {
  const s = scenario("seed", `
process.env.DATA_DIR = ${JSON.stringify(DATA)};
const db = require(${JSON.stringify(path.join(SERVER_DIR, "db.js"))});
const iu = db.stmts.insertUser.run("carol", "bcrypt-hash-for-tests-0001", "PKCAROL", null, "ar", Date.now());
const ic = db.stmts.insertConv.run("dm", null, iu.lastInsertRowid, Date.now());
db.stmts.addMember.run(ic.lastInsertRowid, iu.lastInsertRowid, "owner", Date.now());
db.saveMessage({ conversationId: ic.lastInsertRowid, userId: iu.lastInsertRowid,
  ciphertext: "CLIENT_E2EE_PAYLOAD_MUST_NOT_LEAK_9137", iv: "IVSTRING01", time: Date.now() });
console.log(JSON.stringify({ convId: ic.lastInsertRowid, userId: iu.lastInsertRowid, enabled: db.atRest.enabled }));
db.close();
`);
  const r = runScenario(s);
  assert.ok(r.ok, r.out);
  const j = JSON.parse(r.out.trim().split("\n").pop());
  assert.equal(j.enabled, false);
  const raw = fs.readFileSync(path.join(DATA, "yijeeb.db"), "latin1");
  assert.ok(raw.includes("CLIENT_E2EE_PAYLOAD_MUST_NOT_LEAK_9137"), "وضع النص: القيمة ظاهرة على القرص (السلوك السابق)");
});

test("وضع مشفر جديد: القيم الحساسة تُشفّر على القرص والقراءة شفافة", () => {
  const DATA2 = path.join(TMP, "data-enc");
  const s = scenario("seed-enc", `
process.env.DATA_DIR = ${JSON.stringify(DATA2)};
const db = require(${JSON.stringify(path.join(SERVER_DIR, "db.js"))});
const iu = db.stmts.insertUser.run("dora", "bcrypt-hash-enc-0002", "PKDORA", null, "ar", Date.now());
const ic = db.stmts.insertConv.run("dm", null, iu.lastInsertRowid, Date.now());
db.stmts.addMember.run(ic.lastInsertRowid, iu.lastInsertRowid, "owner", Date.now());
db.saveMessage({ conversationId: ic.lastInsertRowid, userId: iu.lastInsertRowid,
  ciphertext: "CLIENT_E2EE_PAYLOAD_MUST_NOT_LEAK_9137", iv: "IVSTRING01", time: Date.now() });
db.stmts.insertStory.run(iu.lastInsertRowid, "STORY_SECRET_PAYLOAD_77", "IVSTORY9", "text", Date.now(), Date.now() + 3600e3);
const sid = db.db.prepare("SELECT id FROM stories WHERE user_id = ?").get(iu.lastInsertRowid).id;
db.stmts.insertStoryKey.run(sid, iu.lastInsertRowid, "STORYWRAP_33", "IVSK0001");
db.stmts.upsertKeyBackup.run(iu.lastInsertRowid, "BACKUP_CIPHERTEXT_51", "IVBKUP01", "SALT1234", 100000, Date.now());
db.stmts.upsertGroupKey.run(ic.lastInsertRowid, iu.lastInsertRowid, iu.lastInsertRowid, "WRAPPEDKEY_88", "IVGRPK01", "PKWRAP_SNAPSHOT_01", 1, Date.now());
console.log(JSON.stringify({ convId: ic.lastInsertRowid, userId: iu.lastInsertRowid, enabled: db.atRest.enabled, dbPath: db.dbPath }));
db.close();
`);
  const r = runScenario(s, { YIJEEB_DB_PASSWORD: "db-pass-1234" });
  assert.ok(r.ok, r.out);
  const j = JSON.parse(r.out.trim().split("\n").pop());
  assert.equal(j.enabled, true);
  const raw = fs.readFileSync(j.dbPath, "latin1");
  assert.ok(!raw.includes("CLIENT_E2EE_PAYLOAD_MUST_NOT_LEAK_9137"), "الرسالة غير موجودة نصًا على القرص");
  assert.ok(!raw.includes("STORY_SECRET_PAYLOAD_77"), "القصة غير موجودة نصًا");
  assert.ok(!raw.includes("BACKUP_CIPHERTEXT_51"), "النسخة الاحتياطية غير موجودة نصًا");
  assert.ok(!raw.includes("WRAPPEDKEY_88"), "مفتاح المجموعة غير موجود نصًا");
  assert.ok(!raw.includes("bcrypt-hash-enc-0002"), "تجزئة كلمة المرور غير موجودة نصًا");
  assert.ok(raw.includes("enc1:"), "القيم مخزنة بصيغة enc1:");

  // إعادة الفتح بكلمة المرور الصحيحة — القراءة شفافة
  const r2 = runScenario(scenario("reopen", `
process.env.DATA_DIR = ${JSON.stringify(DATA2)};
const db = require(${JSON.stringify(path.join(SERVER_DIR, "db.js"))});
const h = db.getHistory(${j.convId}).messages;
const st = db.stmts.listStories.all(${j.userId}, Date.now());
const bk = db.stmts.getKeyBackup.get(${j.userId});
const gk = db.stmts.getGroupKey.get(${j.convId}, ${j.userId});
console.log(JSON.stringify({ msg: h[0].ciphertext, iv: h[0].iv, story: st[0].ciphertext, wrappedKey: st[0].wrappedKey, keyIv: st[0].keyIv, backup: bk.ciphertext, gk: gk.wrapped_key }));
db.close();
`), { YIJEEB_DB_PASSWORD: "db-pass-1234" });
  assert.ok(r2.ok, r2.out);
  const j2 = JSON.parse(r2.out.trim().split("\n").pop());
  assert.equal(j2.msg, "CLIENT_E2EE_PAYLOAD_MUST_NOT_LEAK_9137");
  assert.equal(j2.iv, "IVSTRING01");
  assert.equal(j2.story, "STORY_SECRET_PAYLOAD_77");
  assert.equal(j2.wrappedKey, "STORYWRAP_33");
  assert.equal(j2.keyIv, "IVSK0001");
  assert.equal(j2.backup, "BACKUP_CIPHERTEXT_51");
  assert.equal(j2.gk, "WRAPPEDKEY_88");
});

test("كلمة مرور خاطئة → رفض فتح القاعدة برسالة واضحة", () => {
  const r = runScenario(scenario("wrong-pw", `
process.env.DATA_DIR = ${JSON.stringify(path.join(TMP, "data-enc"))};
require(${JSON.stringify(path.join(SERVER_DIR, "db.js"))});
`), { YIJEEB_DB_PASSWORD: "totally-wrong-pass" });
  assert.equal(r.ok, false);
  assert.ok(r.out.includes("كلمة مرور قاعدة البيانات"), "رسالة عربية واضحة");
});

test("كلمة مرور مفقودة والقاعدة مشفرة → رفض فتح", () => {
  const r = runScenario(scenario("no-pw", `
process.env.DATA_DIR = ${JSON.stringify(path.join(TMP, "data-enc"))};
require(${JSON.stringify(path.join(SERVER_DIR, "db.js"))});
`));
  assert.equal(r.ok, false);
  assert.ok(r.out.includes("عيّن YIJEEB_DB_PASSWORD"), "توجيه صريح للمشغّل");
});

test("توافق مختلط: صف نصي قديم داخل قاعدة مشفرة يُقرأ ثم يُعاد تشفيره بالترحيل", () => {
  const DATA3 = path.join(TMP, "data-mixed");
  const s = scenario("mixed-setup", `
process.env.DATA_DIR = ${JSON.stringify(DATA3)};
const db = require(${JSON.stringify(path.join(SERVER_DIR, "db.js"))});
const iu = db.stmts.insertUser.run("eve", "bcrypt-hash-mixed-03", "PKEVE", null, "ar", Date.now());
const ic = db.stmts.insertConv.run("dm", null, iu.lastInsertRowid, Date.now());
db.stmts.addMember.run(ic.lastInsertRowid, iu.lastInsertRowid, "owner", Date.now());
// صف قديم نصي مباشرة (محاكاة بيانات سابقة على التفعيل)
db.db.prepare("INSERT INTO messages (conversation_id, sender_id, type, ciphertext, iv, time) VALUES (?, ?, 'text', ?, ?, ?)")
  .run(ic.lastInsertRowid, iu.lastInsertRowid, "LEGACY_PLAINTEXT_MSG_55", "LEGACYIV1", Date.now());
console.log(JSON.stringify({ convId: ic.lastInsertRowid }));
db.close();
`);
  const r = runScenario(s, { YIJEEB_DB_PASSWORD: "mixed-pass-9" });
  assert.ok(r.ok, r.out);
  const j = JSON.parse(r.out.trim().split("\n").pop());

  const raw1 = fs.readFileSync(path.join(DATA3, "yijeeb.db"), "latin1");
  assert.ok(raw1.includes("LEGACY_PLAINTEXT_MSG_55"), "الصف القديم نصي قبل الترحيل");

  const mig = runScenario(path.join(SERVER_DIR, "..", "scripts", "migrate-db-encryption.js"), {
    YIJEEB_DB_PASSWORD: "mixed-pass-9", YIJEEB_DB_PASSWORD_CONFIRM: "mixed-pass-9", DATA_DIR: DATA3, // v4-ط1: التأكيد المزدوج
  });
  assert.ok(mig.ok, mig.out);
  assert.ok(mig.out.includes("messages: أُعيد تشفير 1"), mig.out);

  const raw2 = fs.readFileSync(path.join(DATA3, "yijeeb.db"), "latin1");
  assert.ok(!raw2.includes("LEGACY_PLAINTEXT_MSG_55"), "الصف القديم شُفّر بعد الترحيل");
  const r3 = runScenario(scenario("mixed-read", `
process.env.DATA_DIR = ${JSON.stringify(DATA3)};
const db = require(${JSON.stringify(path.join(SERVER_DIR, "db.js"))});
console.log(JSON.stringify({ msg: db.getHistory(${j.convId}).messages[0].ciphertext }));
db.close();
`), { YIJEEB_DB_PASSWORD: "mixed-pass-9" });
  assert.ok(r3.ok, r3.out);
  assert.equal(JSON.parse(r3.out.trim().split("\n").pop()).msg, "LEGACY_PLAINTEXT_MSG_55");
});

test.after(() => { try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* ويندوز */ } });
