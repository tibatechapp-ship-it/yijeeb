"use strict";
/* ============================================================
   جولة مراجعة 2026-12-16 (تشفير agents.db وملفات التصدير):
   1) الغلاف الشفاف: الأعمدة الحساسة تُخزَّن enc1 على القرص وتُقرأ صريحة —
      والصفوف النصية القديمة تبقى مقروءة (توافق خلفي).
   2) ملفات كاملة: enc2 دورة كاملة، عبث = رفض، والملف الخام يمر كما هو.
   3) AgentStore بكلمة مرور: ذاكرات/تذكيرات/سجل التدقيق مشفرة في الملف الخام،
      والقراءة عبر المخزن صريحة — والصادرات/المستندات على القرص مشفرة.
   4) بلا كلمة مرور: مرور مباشر حرفيًا (السلوك القديم).
   ============================================================ */
const { test, describe, before } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");

const enc = require("../db-encryption");
const { wrapDb } = require("../agents/execution/atrest");
// W3: عقود هذا الملف تختبر صيغة enc1 التوافقية للوكلاء — الوضع الصارم (المفعّل
// في وظيفة CI المشفرة) يُمسح هنا حصرًا لأن هذه العقد بالذات تثبت التراجع الرحيم
process.env.REQUIRE_ENCRYPTED_DB = "0";
const { AgentStore } = require("../agents/execution/store");

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-atrest-"));
const PASSWORD = "server-db-pass-16";

describe("الغلاف الشفاف wrapDb — تشفير الأعمدة الحساسة", () => {
  const file = path.join(TMP, "wrap.db");
  const raw = new (require("node:sqlite").DatabaseSync)(file);
  raw.exec("CREATE TABLE items (id TEXT PRIMARY KEY, owner_id TEXT, content TEXT, note TEXT)");
  const cipher = enc.makeFieldCipher(enc.deriveKey(PASSWORD, enc.newSaltB64()));
  const db = wrapDb(raw, cipher);

  test("الكتابة تشفّر عمود content حصرًا — والقراءة تعيد الصريح", () => {
    db.prepare("INSERT INTO items (id, owner_id, content, note) VALUES (?, ?, ?, ?)")
      .run("i1", "u1", "سر المكالمة السري", "عام");
    // قراءة خام من القاعدة مباشرة — الملف يظهر enc1 حصرًا في العمود الحساس
    const rawRow = raw.prepare("SELECT * FROM items WHERE id = 'i1'").get();
    assert.match(rawRow.content, /^enc1:/, "المحتوى مشفر على القرص");
    assert.equal(rawRow.note, "عام", "العمود غير الحساس صريح");
    assert.equal(rawRow.owner_id, "u1", "المالك صريح (يُبحث به)");
    // القراءة عبر الغلاف — صريحة
    const row = db.prepare("SELECT * FROM items WHERE id = 'i1'").get();
    assert.equal(row.content, "سر المكالمة السري");
    assert.equal(row.note, "عام");
    const rows = db.prepare("SELECT * FROM items WHERE owner_id = ?").all("u1");
    assert.equal(rows.length, 1);
    assert.equal(rows[0].content, "سر المكالمة السري");
  });
  test("الصفوف النصية القديمة تبقى مقروءة (توافق خلفي)", () => {
    raw.prepare("INSERT INTO items (id, owner_id, content, note) VALUES ('i2', 'u1', 'قديم صريح', 'n')").run();
    const row = db.prepare("SELECT * FROM items WHERE id = 'i2'").get();
    assert.equal(row.content, "قديم صريح", "بلا بادئة enc1 يمر كما هو");
  });
});

describe("ملفات كاملة enc2 — دورة وعبث وتوافق", () => {
  const key = enc.deriveKey(PASSWORD, enc.newSaltB64());
  test("دورة كاملة: buffer → مشفر → الأصل حرفيًا", () => {
    const buf = Buffer.from("بيانات التصدير — JSON كامل", "utf8");
    const ct = enc.encryptBuffer(key, buf);
    assert.ok(ct.toString("utf8", 0, 5).startsWith("enc2:"));
    assert.notEqual(ct.toString("hex"), buf.toString("hex"));
    assert.equal(enc.decryptBuffer(key, ct).toString("utf8"), buf.toString("utf8"));
  });
  test("عبث محدد داخل البصمة = رفض فك (حرف صالح مختلف — لا اعتماد على موضع بايت)", () => {
    const buf = Buffer.from("x".repeat(100), "utf8");
    const ct = enc.encryptBuffer(key, buf);
    const s = ct.toString("utf8");
    // أول حرف من بصمة base64url — استبداله بحرف صالح آخر يغيّر بتاته حتميًا
    const head = s.slice(0, s.length - 22);
    const tag = s.slice(s.length - 22);
    const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const flipped = (tag[0] === "B" ? "C" : "B") + tag.slice(1);
    const tampered = Buffer.from(head + flipped, "utf8");
    assert.notEqual(tampered.toString("hex"), ct.toString("hex"));
    assert.throws(() => enc.decryptBuffer(key, tampered));
  });
  test("بصمة مقصوصة (15 بايت) مرفوضة — authTagLength مثبت 16 (درس CI 2026-12-16)", () => {
    const buf = Buffer.from("y".repeat(64), "utf8");
    const ct = enc.encryptBuffer(key, buf);
    const s = ct.toString("utf8");
    // قص آخر حرفين من بصمة base64url → tag مُفكوك 15 بايت — كان يمر ببادئة مطابقة قبل التثبيت
    const truncated = Buffer.from(s.slice(0, s.length - 2), "utf8");
    assert.throws(() => enc.decryptBuffer(key, truncated), "التثبيت يمنع البصمة المقصوصة");
  });
  test("ملف خام بلا بادئة يمر كما هو (ملفات ما قبل التفعيل)", () => {
    const plain = Buffer.from("# مستند قديم", "utf8");
    assert.equal(enc.decryptBuffer(key, plain).toString("utf8"), plain.toString("utf8"));
  });
  test("مفتاح خاطئ = رفض (لا فك بمفتاح قاعدة أخرى)", () => {
    const other = enc.deriveKey(PASSWORD, enc.newSaltB64()); // ملح مختلف
    const ct = enc.encryptBuffer(key, Buffer.from("s", "utf8"));
    assert.throws(() => enc.decryptBuffer(other, ct));
  });
});

describe("AgentStore بكلمة مرور — القاعدة والملفات على القرص", () => {
  const dir = path.join(TMP, "data-pw");
  let store = null;

  before(() => { store = new AgentStore(dir, { dbPassword: PASSWORD }); });

  test("الذاكرة: المحتوى مشفر في الملف الخام وصريح عبر المخزن", () => {
    store.insertMemory({ id: "m1", owner_id: "u9", scope: "personal", kind: "personal", content: "أنا أحب القهوة في الصباح", source: "user", created_at: new Date().toISOString() });
    const raw = new (require("node:sqlite").DatabaseSync)(path.join(dir, "agents.db"), { readOnly: true });
    const diskRow = raw.prepare("SELECT * FROM memories WHERE id = 'm1'").get();
    assert.match(diskRow.content, /^enc1:/, "ذاكرة المستخدم مشفرة على القرص");
    raw.close();
    const rows = store.listMemories("u9");
    assert.equal(rows.length, 1);
    assert.equal(rows[0].content, "أنا أحب القهوة في الصباح");
  });
  test("التذكيرات والإشعارات: النص مشفر على القرص", () => {
    store.insertReminder({ id: "r1", user_id: "u9", text: "اجتماع الساعة خمسة", remind_at: Date.now() + 3600e3, created_at: new Date().toISOString() });
    store.insertNotification({ id: "n1", to_user_id: "u9", text: "تذكير بالموعد", created_at: new Date().toISOString() });
    const raw = new (require("node:sqlite").DatabaseSync)(path.join(dir, "agents.db"), { readOnly: true });
    assert.match(raw.prepare("SELECT * FROM reminders WHERE id = 'r1'").get().text, /^enc1:/);
    assert.match(raw.prepare("SELECT * FROM notifications WHERE id = 'n1'").get().text, /^enc1:/);
    raw.close();
    assert.equal(store.listReminders("u9")[0].text, "اجتماع الساعة خمسة");
  });
  test("سجل التدقيق: payload مشفر والسلسلة تنجو (فك شفاف يعيد البصمة الصحيحة)", () => {
    store.insertLedgerEvent(1, "tool.exec", "u9", new Date().toISOString(), { tool: "memory.add", args: "سرية" }, "0", "hash-x");
    const raw = new (require("node:sqlite").DatabaseSync)(path.join(dir, "agents.db"), { readOnly: true });
    assert.match(raw.prepare("SELECT * FROM ledger_events WHERE seq = 1").get().payload_json, /^enc1:/);
    raw.close();
    const ev = store.allLedgerEvents()[0];
    assert.deepEqual(ev.payload, { tool: "memory.add", args: "سرية" }, "الفك الشفاف يعيد الحمولة للتحقق");
  });
  test("ملفات التصدير والمستندات على القرص: enc3 بسياق اسمها — والقراءة العكسية صحيحة", () => {
    // ملف صادرات يدوي عبر fileEnc — ومستند عبر fileEnc نفسه — الجولة البحثية:
    // enc3 يربط اسم الملف بالبصمة بـAAD فلا إعادة وسام تحت اسم آخر
    const expPath = path.join(store.exportDir, "exp-test.json");
    const docPath = path.join(store.docsDir, "doc-test.md");
    fs.writeFileSync(expPath, store.fileEnc(Buffer.from(JSON.stringify({ kind: "memory", count: 1, items: [{ content: "سرية" }] })), "exp-test.json"));
    fs.writeFileSync(docPath, store.fileEnc(Buffer.from("# تقرير\n\nمحتوى", "utf8"), "doc-test.md"));
    assert.equal(fs.readFileSync(expPath).toString("utf8", 0, 5), "enc3:", "الصادرة مشفرة بسياق اسمها");
    assert.equal(fs.readFileSync(docPath).toString("utf8", 0, 5), "enc3:", "المستند مشفر بسياق اسمه");
    assert.deepEqual(JSON.parse(store.fileDec(fs.readFileSync(expPath), "exp-test.json").toString("utf8")).items[0].content, "سرية");
    assert.equal(store.fileDec(fs.readFileSync(docPath), "doc-test.md").toString("utf8"), "# تقرير\n\nمحتوى");
    // تحكم معكوس: نفس البايتات تحت اسم آخر (إعادة وسام) تُرفض عند الفك
    assert.throws(() => store.fileDec(fs.readFileSync(expPath), "doc-test.md"), /إعادة وسام/);
  });
  test("ملح التشفير محفوظ في meta — وإعادة فتح بنفس الكلمة يقرأ البيانات نفسها", () => {
    const raw = new (require("node:sqlite").DatabaseSync)(path.join(dir, "agents.db"), { readOnly: true });
    assert.ok(raw.prepare("SELECT value FROM meta WHERE key = 'atrest_salt'").get().value, "ملح محفوظ");
    raw.close();
    store.close();
    const reopen = new AgentStore(dir, { dbPassword: PASSWORD });
    assert.equal(reopen.listMemories("u9")[0].content, "أنا أحب القهوة في الصباح", "البيانات تنجو إعادة التشغيل");
    reopen.close();
  });
});

describe("AgentStore بلا كلمة مرور — مرور مباشر حرفيًا", () => {
  test("لا تشفير ولا enc1 على القرص (وضع التطوير/الاختبار)", () => {
    const dir = path.join(TMP, "data-plain");
    const store = new AgentStore(dir);
    store.insertMemory({ id: "m2", owner_id: "u1", scope: "personal", kind: "personal", content: "نص عادي", source: "user", created_at: new Date().toISOString() });
    const raw = new (require("node:sqlite").DatabaseSync)(path.join(dir, "agents.db"), { readOnly: true });
    assert.equal(raw.prepare("SELECT * FROM memories WHERE id = 'm2'").get().content, "نص عادي", "بلا تشفير كما كان");
    raw.close();
    store.close();
  });
});
