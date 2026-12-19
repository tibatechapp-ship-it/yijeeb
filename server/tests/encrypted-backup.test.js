"use strict";
/* ============================================================
   اختبارات F4-ت15: النسخ الاحتياطي المشفر — تصدير/استيراد بيانات المستخدم
   (خادم حي + عميل تشفير حقيقي WebCrypto)
   ============================================================ */
const { test, describe } = require("node:test");
const { validPubRaw } = require("./helpers/valid-key");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { spawn } = require("child_process");
const { io } = require("socket.io-client");
const C = require("../../app/crypto.js");

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-backup-"));
const PORT = 3241;
const BASE = `http://127.0.0.1:${PORT}`;
let child = null;
const A = { u: "bk_a_" + crypto.randomBytes(3).toString("hex"), token: null, socket: null };
const B = { u: "bk_b_" + crypto.randomBytes(3).toString("hex"), token: null };
const KP_A = validPubRaw(); // نقطة P-256 حقيقية — الخادم يرفض الهويات العشوائية
const KP_B = validPubRaw();

const api = async (p, { method = "GET", body, token } = {}) => {
  const r = await fetch(BASE + p, {
    method,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: "Bearer " + token } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: r.status, data: await r.json().catch(() => null) };
};

describe("F4-ت15: النسخة الاحتياطية المشفرة", () => {
  test("تشغيل الخادم المعزول", async () => {
    child = spawn(process.execPath, [path.join(__dirname, "..", "server.js")], {
      cwd: path.join(__dirname, ".."),
      env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "x".repeat(32), PUSH_BATCH_MS: "0" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    child.on("error", () => {});
    for (let i = 0; i < 80; i++) {
      try { const r = await fetch(BASE + "/health"); if (r.ok) return; } catch { /* */ }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error("server did not start");
  });

  test("تسجيل وإنشاء محادثة ورسالتين", async () => {
    const ra = await api("/api/auth/register", { method: "POST", body: { username: A.u, password: "secret123", publicKey: KP_A } });
    const rb = await api("/api/auth/register", { method: "POST", body: { username: B.u, password: "secret123", publicKey: KP_B } });
    assert.equal(ra.status, 200); assert.equal(rb.status, 200);
    A.token = ra.data.token; B.token = rb.data.token;
    A.uid = ra.data.user.id;
    const conv = await api("/api/conversations", { method: "POST", token: A.token, body: { type: "dm", name: "أرشيفي", members: [B.u] } });
    A.convId = conv.data.id;
    A.socket = io(BASE, { auth: { token: A.token }, transports: ["websocket"] });
    await new Promise((res) => A.socket.on("connect", res));
    let acks = 0;
    const twoAcks = new Promise((res) => A.socket.on("message:ack", () => { if (++acks === 2) res(); }));
    A.socket.emit("message", { conversationId: A.convId, ciphertext: "Zmlyc3QtY2lwaGVydGV4dA==", iv: "aXYx", type: "text", ts: Date.now(), localId: "bk-l1-" + crypto.randomBytes(3).toString("hex"), key_version: 1 });
    A.socket.emit("message", { conversationId: A.convId, ciphertext: "c2Vjb25kLWNpcGhlcnRleHQ=", iv: "aXYy", type: "text", ts: Date.now(), localId: "bk-l2-" + crypto.randomBytes(3).toString("hex"), key_version: 1 });
    await Promise.race([twoAcks, new Promise((res) => setTimeout(res, 4000))]);
    await new Promise((r) => setTimeout(r, 200));
  });

  test("التصدير: شكل صحيح ورسالتان بنصوصهما المعتمة وزمن مضبب — بلا بيانات الغير", async () => {
    const r = await api("/api/backup/export", { token: A.token });
    assert.equal(r.status, 200);
    assert.equal(r.data.v, 1);
    assert.equal(r.data.user.username, A.u);
    assert.ok(Array.isArray(r.data.conversations) && r.data.conversations.length >= 1);
    const mine = r.data.conversations.find((c) => c.name === "أرشيفي");
    assert.ok(mine, "المحادثة موجودة");
    assert.equal(mine.messages.length, 2);
    // النصان المعتمان كما هما — الترتيب حسب الزمن المضبب وقد يتساوى في نفس المللي ثانية
    const cts = mine.messages.map((m) => m.ciphertext).sort();
    assert.deepEqual(cts, ["Zmlyc3QtY2lwaGVydGV4dA==", "c2Vjb25kLWNpcGhlcnRleHQ="]);
    assert.ok(mine.messages.every((m) => Number.isInteger(m.time) && Number.isInteger(m.key_version)));
    // بلا مستخدمين آخرين في الملف
    assert.ok(!JSON.stringify(r.data).includes(B.u));
  });

  test("التصدير يتطلب مصادقة", async () => {
    const r = await api("/api/backup/export");
    assert.equal(r.status, 401);
  });

  test("دورة تشفير العميل كاملة: createKeyBackup → restoreFromBackup → payload أصلي", async () => {
    const raw = (await api("/api/backup/export", { token: A.token })).data;
    const encrypted = await C.createKeyBackup("عبارة-قوية-123!", raw);
    const restored = await C.restoreFromBackup("عبارة-قوية-123!", encrypted);
    assert.deepEqual(restored, raw);
    // عبارة خاطئة → فشل صريح (GCM tag)
    await assert.rejects(() => C.restoreFromBackup("عبارة-خاطئة", encrypted));
  });

  test("حدود PBKDF2: iterations خارج النطاق ⇒ رَمي — لا DoS ولا إضعاف KDF من حمولة مصنوعة", async () => {
    const raw = (await api("/api/backup/export", { token: A.token })).data;
    const encrypted = await C.createKeyBackup("عبارة-قوية-123!", raw);
    const mk = (iterations) => ({ ...encrypted, iterations });
    // تحت الحد الأدنى: إضعاف KDF (حتى حلقة واحدة) مرفوض صراحة
    await assert.rejects(() => C.restoreFromBackup("عبارة-قوية-123!", mk(1)), /خارج النطاق/, "دورة واحدة ⇒ رَمي");
    await assert.rejects(() => C.restoreFromBackup("عبارة-قوية-123!", mk(99999)), /خارج النطاق/, "تحت 100000 ⇒ رَمي");
    // فوق الحد الأعلى: DoS بمليارات الدورات مرفوض قبل الاشتقاق
    await assert.rejects(() => C.restoreFromBackup("عبارة-قوية-123!", mk(4000001)), /خارج النطاق/, "فوق 4000000 ⇒ رَمي");
    await assert.rejects(() => C.restoreFromBackup("عبارة-قوية-123!", mk(1e12)), /خارج النطاق/, "قيمة فلكية ⇒ رَمي");
    // غير صحيح الرقم: نص/عشري/NaN — كلها رفض قبل أي اشتقاق
    await assert.rejects(() => C.restoreFromBackup("عبارة-قوية-123!", mk("600000")), /خارج النطاق/, "نص ⇒ رَمي");
    await assert.rejects(() => C.restoreFromBackup("عبارة-قوية-123!", mk(600000.5)), /خارج النطاق/, "عشري ⇒ رَمي");
    // القيمة المنشأة نفسها تعمل (الحاجز لا يكسر النسخ المشروعة)
    const ok = await C.restoreFromBackup("عبارة-قوية-123!", mk(600000));
    assert.deepEqual(ok, raw, "600000 مشروعة تمر");
  });

  test("حدا PBKDF2 مقبولان: deriveBackupKey يحسم مفتاحًا عند 100000 و4000000 — بلا رَمي", async () => {
    const salt = Buffer.from("0123456789abcdef").toString("base64");
    const floor = await C.deriveBackupKey("عبارة-قوية-123!", salt, 100000);
    assert.ok(floor, "الحد الأدنى نفسه مقبول — الاستعادة الشرعية لا تنكسر");
    const ceil = await C.deriveBackupKey("عبارة-قوية-123!", salt, 4000000);
    assert.ok(ceil, "الحد الأعلى نفسه مقبول — مسار التشديد المستقبلي مفتوح");
  });

  test("الاستيراد: محادثة أرشيفية جديدة يملكها المستورد برسائلها وزمنها", async () => {
    const raw = (await api("/api/backup/export", { token: A.token })).data;
    const r = await api("/api/backup/import", { method: "POST", token: A.token, body: { conversations: raw.conversations } });
    assert.equal(r.status, 200);
    assert.equal(r.data.created, raw.conversations.length);
    const arch = r.data.conversations[0];
    assert.equal(arch.messages, 2);
    const hist = await api(`/api/conversations/${arch.id}/messages`, { token: A.token });
    assert.equal(hist.data.messages.length, 2);
    // كل الرسائل المستعادة ملك المستورد (أرشيف)
    assert.ok(hist.data.messages.every((m) => m.senderId === A.uid), "senderId = المستورد");
  });

  test("حدود الاستيراد: 50 محادثة و5000 رسالة كحد أقصى", async () => {
    const many = Array.from({ length: 51 }, (_, i) => ({ type: "group", name: "c" + i, messages: [] }));
    const r1 = await api("/api/backup/import", { method: "POST", token: A.token, body: { conversations: many } });
    assert.equal(r1.status, 400);
    const big = [{ type: "group", name: "big", messages: Array.from({ length: 5001 }, () => ({ ciphertext: "WA==", iv: "aXY=" })) }];
    const r2 = await api("/api/backup/import", { method: "POST", token: A.token, body: { conversations: big } });
    assert.ok([400, 413].includes(r2.status), "400 حدها الخادمي أو 413 حد الجسم 64kb — كلاهما رفض صحيح");
    const empty = await api("/api/backup/import", { method: "POST", token: A.token, body: { conversations: [] } });
    assert.equal(empty.status, 400);
  });

  test("الاستيراد يتطلب مصادقة", async () => {
    const r = await api("/api/backup/import", { method: "POST", body: { conversations: [] } });
    assert.equal(r.status, 401);
  });

  /* ---------- تدقيق التقرير الخارجي (P1): استعادة المرفقات كاملة ---------- */
  test("المرفقات: رفع مرفق + رسالة مرتبطة → تصدير يشمل الملف المعتم → استيراد يعيد الملف والربط", async () => {
    const orig = Buffer.from("ATTACH-SECRET-BYTES-" + crypto.randomBytes(8).toString("hex"), "utf8");
    // رفع مرفق مشفر «طرف-لطرف» (الخادم ينقل بايتات معتمة)
    const up = await fetch(BASE + `/api/attachments?conversationId=${A.convId}`, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", Authorization: "Bearer " + A.token },
      body: orig,
    });
    const upData = await up.json();
    assert.equal(up.status, 200, JSON.stringify(upData));
    const attId = upData.id;
    assert.match(attId, /^[a-f0-9]{32}$/);
    // رسالة مرتبطة بالمرفق (النوع الخارجي نص — صفر ميتاداتا)
    let acked = false;
    const ack = new Promise((res) => A.socket.on("message:ack", () => { acked = true; res(); }));
    A.socket.emit("message", { conversationId: A.convId, ciphertext: "YXR0YWNoLWNpcGhlcnRleHQ=", iv: "aXYz", type: "text", attachmentId: attId, ts: Date.now(), localId: "bk-l3-" + crypto.randomBytes(3).toString("hex"), key_version: 1 });
    await Promise.race([ack, new Promise((res) => setTimeout(res, 4000))]);
    assert.ok(acked, "الرسالة بالمرفق قُبلت");
    await new Promise((r) => setTimeout(r, 200));

    // التصدير يشمل: attachment_id في الرسالة + الملف المعتم base64 في attachments
    const raw = (await api("/api/backup/export", { token: A.token })).data;
    const mine = raw.conversations.find((c) => c.name === "أرشيفي");
    assert.ok(mine, "المحادثة موجودة في التصدير");
    const msgWithAtt = mine.messages.find((m) => m.attachment_id === attId);
    assert.ok(msgWithAtt, "الرسالة تحمل attachment_id");
    const attRec = (mine.attachments || []).find((a) => a.id === attId);
    assert.ok(attRec, "المرفق مصدَّر ضمن قائمة attachments");
    assert.deepEqual(Buffer.from(attRec.data, "base64"), orig, "بايتات الملف المعتم مطابقة حرفيًا");

    // الاستيراد: يعيد إنشاء المرفق وملفه وربط الرسالة
    const imp = await api("/api/backup/import", { method: "POST", token: A.token, body: { conversations: raw.conversations } });
    assert.equal(imp.status, 200);
    const arch = imp.data.conversations.find((c) => c.name === "أرشيفي");
    assert.equal(arch.attachments, 1, "مرفق واحد أعيد إنشاؤه");
    const hist = await api(`/api/conversations/${arch.id}/messages`, { token: A.token });
    const restoredMsg = hist.data.messages.find((m) => m.attachmentId);
    assert.ok(restoredMsg, "الرسالة المستعادة مرتبطة بمرفق");
    assert.notEqual(restoredMsg.attachmentId, attId, "معرف جديد لا إعادة استخدام المعرف القديم في محادثة أخرى");

    // الملف الفعلي على القرص + التنزيل يعيد البايتات نفسها
    const dl = await fetch(`${BASE}/api/attachments/${restoredMsg.attachmentId}`, { headers: { Authorization: "Bearer " + A.token } });
    assert.equal(dl.status, 200);
    assert.deepEqual(Buffer.from(await dl.arrayBuffer()), orig, "التنزيل يعيد الملف الأصلي بايتًا بايتًا");
  });

  test("إيقاف الخادم", async () => {
    try { A.socket.disconnect(); } catch { /* */ }
    if (child) { child.kill(); await new Promise((r) => { child.on("exit", r); setTimeout(r, 1500); }); }
    assert.ok(true);
  });
});
