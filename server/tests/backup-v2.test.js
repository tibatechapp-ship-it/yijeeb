"use strict";
/* ============================================================
   اختبارات M2.4 — النسخ الاحتياطي الإصدار 2 (خادم حي + عميل حقيقي):
   1) غلاف v2 مربوط بسياق الحساب (AAD) — أي تحريف أو نقل لحساب آخر يُرفض.
   2) تحريف بايت واحد في المعتم → رفض GCM صريح (رفض نسخة مخترقة).
   3) توافق خلفي: أغلفة v1 القديمة ما زال فكّها يعمل.
   4) الاستعادة الكاملة على جهاز جديد: دخول من جهاز/جلسة ثانية
      ثم استيراد الأرشيف وقراءة الرسائل بعودتها.
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { spawn } = require("child_process");
const { io } = require("socket.io-client");
const C = require("../../app/crypto.js");

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-bkv2-"));
const PORT = 3250;
const BASE = `http://127.0.0.1:${PORT}`;
let child = null;
const U = { u: "bk_v2_" + crypto.randomBytes(3).toString("hex"), token: null, token2: null, uid: null };
const KP_A = "BPk5umVXwFJ4dSno9dYbrEbPXDXmo0KkvGsZpqQpPyz4rVZwH3PTPoRkRUTtNjnOeUHNNKdFSCsNB MbLcu2XjVM=".replace(/\s/g, "");
const KP_B = "BLLBQmKxkY9dqAFWbgpD0iJ7yCQ5PmZcMXKCn5unEwnRxmDdEcnRfYwDsSZCHv6GUCQ9BdcXfMwmqB5vX N1Vjgs=".replace(/\s/g, "");

const api = async (p, { method = "GET", body, token } = {}) => {
  const r = await fetch(BASE + p, {
    method,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: "Bearer " + token } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: r.status, data: await r.json().catch(() => null) };
};

describe("M2.4: غلاف النسخة v2 المربوط بالحساب", () => {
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

  test("تسجيل + محادثة أرشيفية برسالة واحدة", async () => {
    const ra = await api("/api/auth/register", { method: "POST", body: { username: U.u, password: "secret123", publicKey: KP_A } });
    const rb = await api("/api/auth/register", { method: "POST", body: { username: U.u + "_peer", password: "secret123", publicKey: KP_B } });
    assert.equal(ra.status, 200); assert.equal(rb.status, 200);
    U.token = ra.data.token; U.uid = ra.data.user.id;
    const conv = await api("/api/conversations", { method: "POST", token: U.token, body: { type: "dm", name: "أرشيف-ج2", members: [U.u + "_peer"] } });
    U.convId = conv.data.id;
    U.socket = io(BASE, { auth: { token: U.token }, transports: ["websocket"] });
    await new Promise((res) => U.socket.on("connect", res));
    const ack = new Promise((res) => U.socket.on("message:ack", res));
    U.socket.emit("message", { conversationId: U.convId, ciphertext: "cGF5bG9hZA==", iv: "aXY=", type: "text", ts: Date.now(), localId: "v2-l1", key_version: 1 });
    await Promise.race([ack, new Promise((r) => setTimeout(r, 4000))]);
    await new Promise((r) => setTimeout(r, 200));
  });

  test("غلاف v2: تصدير → تشفير مربوط بالحساب → استعادة بسياق الحساب نفسه = payload أصلي", async () => {
    const raw = (await api("/api/backup/export", { token: U.token })).data;
    const env = await C.createKeyBackup("عبارة-v2-قوية!", raw, { aad: U.u });
    assert.equal(env.v, 2);
    assert.equal(env.aad, U.u);
    const restored = await C.restoreFromBackup("عبارة-v2-قوية!", env, { aad: U.u });
    assert.deepEqual(restored, raw);
    // المسار المحلي: استعادة دون تصريح سياق — تفك بسياق الغلاف نفسه
    const local = await C.restoreFromBackup("عبارة-v2-قوية!", env);
    assert.deepEqual(local, raw);
  });

  test("رفض النسخة المخترقة: تحريف بايت واحد في المعتم → فشل GCM صريح", async () => {
    const raw = (await api("/api/backup/export", { token: U.token })).data;
    const env = await C.createKeyBackup("عبارة-v2-قوية!", raw, { aad: U.u });
    const bytes = Buffer.from(env.ciphertext, "base64");
    bytes[0] ^= 0x01;
    const tampered = { ...env, ciphertext: bytes.toString("base64") };
    await assert.rejects(() => C.restoreFromBackup("عبارة-v2-قوية!", tampered, { aad: U.u }));
    // تحريف سياق الحساب المصرَّح به أيضًا → رفض (نقل النسخة لحساب آخر مستحيل)
    await assert.rejects(() => C.restoreFromBackup("عبارة-v2-قوية!", env, { aad: U.u + "_آخر" }));
  });

  test("توافق خلفي: غلاف v1 القديم (بلا aad) يُفك كما هو", async () => {
    const raw = (await api("/api/backup/export", { token: U.token })).data;
    const env = await C.createKeyBackup("عبارة-v1-قديمة", raw); // بلا opts → v1
    assert.equal(env.v, undefined);
    assert.equal(env.aad, undefined);
    const restored = await C.restoreFromBackup("عبارة-v1-قديمة", env);
    assert.deepEqual(restored, raw);
  });

  test("الاستعادة الكاملة على جهاز جديد: دخول من جهاز ثانٍ → استيراد الأرشيف → الرسائل بعودتها", async () => {
    // "الجهاز الجديد": جلسة ثانية للمالك نفسه بمعرّف جهاز مختلف
    const rl = await api("/api/auth/login", { method: "POST", body: { username: U.u, password: "secret123", device: { id: "dev-new-2", name: "جهاز جديد", platform: "Linux" } } });
    assert.equal(rl.status, 200);
    U.token2 = rl.data.token;
    // ملف النسخة المشفر (كما يصدره الجهاز القديم)
    const raw = (await api("/api/backup/export", { token: U.token })).data;
    const blob = { format: "yijeeb-backup", ...(await C.createKeyBackup("عبارة-v2-قوية!", raw, { aad: U.u })) };
    // فك على الجهاز الجديد والتحقق من سياق الحساب ثم الاستيراد
    const payload = await C.restoreFromBackup("عبارة-v2-قوية!", blob, { aad: U.u });
    assert.ok(Array.isArray(payload.conversations) && payload.conversations.length >= 1);
    const imp = await api("/api/backup/import", { method: "POST", token: U.token2, body: { conversations: payload.conversations } });
    assert.equal(imp.status, 200);
    assert.equal(imp.data.created, payload.conversations.length);
    const arch = imp.data.conversations[0];
    const hist = await api(`/api/conversations/${arch.id}/messages`, { token: U.token2 });
    assert.equal(hist.data.messages.length, 1);
    assert.ok(hist.data.messages.every((m) => m.senderId === U.uid), "senderId = المالك على الجهاز الجديد");
  });

  test("إيقاف الخادم", async () => {
    try { U.socket.disconnect(); } catch { /* */ }
    if (child) { child.kill(); await new Promise((r) => { child.on("exit", r); setTimeout(r, 1500); }); }
    assert.ok(true);
  });
});
