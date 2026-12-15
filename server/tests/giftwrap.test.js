"use strict";
/* ============================================================
   اختبارات F4-ت4: Gift Wrap — رموز التوجيه المعتمة والمظروف الخارجي الموحد
   1) وحدة: تفرد الرمز لكل (محادثة، مستخدم) والعزل بين المستخدمين
   2) تكامل خادم حي: القائمة تحمل رموزًا لكل عضو، التوجيه برمز يعمل،
      البث لكل عضو برمزه هو — بلا معرف محادثة/نوع/مرسل/اسم على الطريق،
      ACK بالمعرف المحلي، dedupe، والطابع المضبب معقول يُقبل والشاذ يُرفض.
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { spawn } = require("child_process");
const { io } = require("socket.io-client");

// ===== 1) وحدة على قاعدة معزولة =====
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-gw-"));
process.env.DATA_DIR = TMP;
const { db, stmts, ensureRoutingToken } = require("../db");

describe("F4-ت4: رموز التوجيه (وحدة)", () => {
  const uidA = db.prepare("INSERT INTO users (username, password_hash, public_key, locale, created_at) VALUES ('gwa', 'h', 'pk', 'ar', ?)").run(Date.now()).lastInsertRowid;
  const uidB = db.prepare("INSERT INTO users (username, password_hash, public_key, locale, created_at) VALUES ('gwb', 'h', 'pk', 'ar', ?)").run(Date.now()).lastInsertRowid;
  const cid = db.prepare("INSERT INTO conversations (type, name, owner_id, created_at) VALUES ('dm', NULL, ?, ?)").run(uidA, Date.now()).lastInsertRowid;
  db.prepare("INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, 'owner', ?)").run(cid, uidA, Date.now());
  db.prepare("INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)").run(cid, uidB, Date.now());

  test("الرمز ثابت لكل (محادثة، مستخدم) — بكسل لا يُنشئ جديدًا", () => {
    const t1 = ensureRoutingToken(cid, uidA);
    const t2 = ensureRoutingToken(cid, uidA);
    assert.equal(t1, t2);
    assert.match(t1, /^[0-9a-f]{32}$/);
  });

  test("رمز A مختلف عن رمز B لنفس المحادثة — لا رمز مشترك", () => {
    const ta = ensureRoutingToken(cid, uidA);
    const tb = ensureRoutingToken(cid, uidB);
    assert.notEqual(ta, tb);
  });

  test("resolveRoutingToken: المالك يُحل، والغريب لا — الرمز مرتبط بمستخدمه", () => {
    const ta = ensureRoutingToken(cid, uidA);
    assert.equal(stmts.resolveRoutingToken.get(ta, uidA).conversation_id, cid);
    assert.equal(stmts.resolveRoutingToken.get(ta, uidB), undefined);
    assert.equal(stmts.resolveRoutingToken.get("deadbeef", uidA), undefined);
  });

  test("حذف المحادثة يمحو رموزها (ON DELETE CASCADE)", () => {
    const c2 = db.prepare("INSERT INTO conversations (type, name, owner_id, created_at) VALUES ('dm', NULL, ?, ?)").run(uidA, Date.now()).lastInsertRowid;
    db.prepare("INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, 'owner', ?)").run(c2, uidA, Date.now());
    const t = ensureRoutingToken(c2, uidA);
    db.prepare("DELETE FROM conversations WHERE id = ?").run(c2);
    assert.equal(stmts.resolveRoutingToken.get(t, uidA), undefined);
  });

  test("ترحيل v2: عمود local_id وفهرسه موجودان", () => {
    const cols = db.prepare("PRAGMA table_info(messages)").all().map((c) => c.name);
    assert.ok(cols.includes("local_id"), "local_id column");
    const idx = db.prepare("SELECT name FROM sqlite_master WHERE type='index' AND name='idx_messages_sender_local'").get();
    assert.ok(idx, "partial unique index");
    const ver = db.prepare("PRAGMA user_version").get().user_version;
    assert.ok(ver >= 2, "user_version=" + ver);
  });

  test("dedupe خادمي: findMessageByLocal يعيد الصف الأصلي — الإدراج المكرر يفشل بالقيد", () => {
    const lid = "L" + crypto.randomBytes(8).toString("hex");
    const info = stmts.insertMessage.run(cid, uidA, "text", "ct", "iv", 0, Date.now(), 1, null, lid);
    const dup = stmts.findMessageByLocal.get(uidA, lid);
    assert.equal(dup.id, info.lastInsertRowid);
    assert.throws(() => stmts.insertMessage.run(cid, uidA, "text", "ct2", "iv2", 0, Date.now(), 1, null, lid));
    // نفس المعرف لمستخدم آخر مسموح — التفرد (مرسل، معرف)
    const info2 = stmts.insertMessage.run(cid, uidB, "text", "ct3", "iv3", 0, Date.now(), 1, null, lid);
    assert.ok(info2.lastInsertRowid);
  });
});

// ===== 2) تكامل خادم حي =====
describe("F4-ت4: المظروف الخارجي الموحد (خادم حي)", () => {
  const TMP2 = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-gw-server-"));
  const PORT = 3231;
  const BASE = `http://127.0.0.1:${PORT}`;
  let child = null;
  const A = { u: "gwsa_" + crypto.randomBytes(3).toString("hex"), p: "secret123", token: null, kp: null, socket: null };
  const B = { u: "gwsb_" + crypto.randomBytes(3).toString("hex"), p: "secret123", token: null, kp: null, socket: null };
  const KP_A = "BPk5umVXwFJ4dSno9dYbrEbPXDXmo0KkvGsZpqQpPyz4rVZwH3PTPoRkRUTtNjnOeUHNNKdFSCsN BMbLcu2XjVM=".replace(/\s/g, "");
  const KP_B = "BLLBQmKxkY9dqAFWbgpD0iJ7yCQ5PmZcMXKCn5unEwnRxmDdEcnRfYwDsSZCHv6GUCQ9BdcXfMwmqB5vX N1Vjgs=".replace(/\s/g, "");

  const api = async (path, { method = "GET", body, token } = {}) => {
    const r = await fetch(BASE + path, {
      method,
      headers: { "Content-Type": "application/json", ...(token ? { Authorization: "Bearer " + token } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    return { status: r.status, data: await r.json().catch(() => null) };
  };

  test("تشغيل الخادم المعزول", async () => {
    child = spawn(process.execPath, [path.join(__dirname, "..", "server.js")], {
      cwd: path.join(__dirname, ".."),
      env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP2, JWT_SECRET: "x".repeat(32), PUSH_BATCH_MS: "0" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    child.on("error", () => {});
    for (let i = 0; i < 80; i++) {
      try { const r = await fetch(BASE + "/health"); if (r.ok) return; } catch { /* */ }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error("server did not start");
  });

  test("تسجيل مستخدمين وإنشاء محادثة DM", async () => {
    const ra = await api("/api/auth/register", { method: "POST", body: { username: A.u, password: A.p, publicKey: KP_A } });
    const rb = await api("/api/auth/register", { method: "POST", body: { username: B.u, password: B.p, publicKey: KP_B } });
    assert.equal(ra.status, 200); assert.equal(rb.status, 200);
    A.id = ra.data.user.id; B.id = rb.data.user.id;
    A.token = ra.data.token; B.token = rb.data.token;
    const conv = await api("/api/conversations", { method: "POST", token: A.token, body: { type: "dm", members: [B.u] } });
    assert.equal(conv.status, 200);
    A.convId = conv.data.id;
  });

  test("كل عضو يرى رمز توجيه خاصًا به — مختلفان وبلا تسريب للمعرف", async () => {
    const la = await api("/api/conversations", { token: A.token });
    const lb = await api("/api/conversations", { token: B.token });
    const ca = la.data.conversations.find((c) => c.id === A.convId);
    const cb = lb.data.conversations.find((c) => c.id === A.convId);
    assert.ok(ca.token && cb.token, "رموز موجودة");
    assert.notEqual(ca.token, cb.token);
    assert.match(ca.token, /^[0-9a-f]{32}$/);
    A.tk = ca.token; B.tk = cb.token;
  });

  test("by-token: المالك يفتح محادثته برمزه — الغريب برمز غيره يُرفض", async () => {
    const ok = await api("/api/conversations/by-token/" + A.tk, { token: A.token });
    assert.equal(ok.status, 200);
    assert.equal(ok.data.conversation.id, A.convId);
    const bad = await api("/api/conversations/by-token/" + A.tk, { token: B.token });
    assert.equal(bad.status, 404, "رمز A لا يعمل لـ B");
    const none = await api("/api/conversations/by-token/nonexistent0000000000000000000000", { token: A.token });
    assert.equal(none.status, 404);
  });

  test("بث المظروف الموحد: بلا معرف محادثة/نوع/مرسل/اسم — ورمز كل مستقبِل رمزه هو", async () => {
    A.socket = io(BASE, { auth: { token: A.token }, transports: ["websocket"] });
    B.socket = io(BASE, { auth: { token: B.token }, transports: ["websocket"] });
    await Promise.all([
      new Promise((res) => A.socket.on("connect", res)),
      new Promise((res) => B.socket.on("connect", res)),
    ]);
    const gotB = new Promise((res) => B.socket.on("message", res));
    const gotA = new Promise((res) => A.socket.on("message", res));
    const ackP = new Promise((res) => A.socket.on("message:ack", res));
    A.socket.emit("message", {
      tk: A.tk, ciphertext: "Q0lQSEVSVEVYVA==", iv: "aXY=", type: "text",
      ts: Date.now(), localId: "local-" + crypto.randomBytes(4).toString("hex"), key_version: 1,
    });
    const wireB = await gotB;
    const wireA = await gotA;
    const ack = await ackP;

    // المظروف الخارجي: الحقول المعتمة فقط — senderId مُصادَق من الجلسة (درس انتحال
    // المرسل 2026-12-16): هوية المرسل الحقيقية على الطريق ليرفض المستقبل env.f المخالف
    for (const wire of [wireB, wireA]) {
      assert.ok(!("conversationId" in wire), "بلا معرف محادثة على الطريق");
      assert.ok(!("type" in wire), "بلا نوع على الطريق");
      assert.ok(!("senderName" in wire), "بلا اسم على الطريق");
      assert.equal(wire.senderId, A.id, "senderId مُصادَق = هوية الجلسة");
      assert.ok(wire.tk, "رمز التوجيه موجود");
      assert.ok(wire.id > 0 && Number.isInteger(wire.id));
      assert.ok(Number.isInteger(wire.time));
    }
    assert.equal(wireB.tk, B.tk, "رمز B");
    assert.equal(wireA.tk, A.tk, "رمز A");
    assert.equal(wireA.mine, true, "صدى المرسل معلّم mine");
    assert.equal(wireB.mine, false);
    assert.ok(ack.localId && ack.id === wireA.id, "ACK يربط المعرف المحلي بمعرف الخادم");
    A.savedId = wireB.id;
  });

  test("الطابع المضبب: داخل ±6 أيام يُقبل كما هو، والشاذ يُستبدل بزمن الخادم", async () => {
    const gotB = new Promise((res) => B.socket.on("message", res));
    const now = Date.now();
    A.socket.emit("message", { tk: A.tk, ciphertext: "eA==", iv: "aXY=", ts: now - 3 * 86400000, key_version: 1 });
    const w1 = await gotB;
    assert.ok(Math.abs(w1.time - (now - 3 * 86400000)) < 5000, "الطابع المضبب للعميل محفوظ");

    const gotB2 = new Promise((res) => B.socket.on("message", res));
    A.socket.emit("message", { tk: A.tk, ciphertext: "eA==", iv: "aXY=", ts: now - 30 * 86400000, key_version: 1 });
    const w2 = await gotB2;
    assert.ok(Math.abs(w2.time - now) < 5000, "الشاذ → زمن الخادم، لا الطابع البعيد");
  });

  test("dedupe: إعادة إرسال نفس localId لا تُنشئ رسالة ولا تبث ثانية — ACK بمعرف الأصل", async () => {
    const lid = "dup-" + crypto.randomBytes(4).toString("hex");
    const gotB = new Promise((res) => B.socket.on("message", res));
    A.socket.emit("message", { tk: A.tk, ciphertext: "RA==", iv: "aXY=", localId: lid, key_version: 1 });
    const first = await gotB;
    const ackP = new Promise((res) => A.socket.on("message:ack", res));
    const dupB = new Promise((res, rej) => {
      const t = setTimeout(() => res(null), 700);
      B.socket.once("message", () => { clearTimeout(t); rej(new Error("بث مكرر وصل!")); });
    });
    A.socket.emit("message", { tk: A.tk, ciphertext: "RA==", iv: "aXY=", localId: lid, key_version: 1 });
    const ack = await ackP;
    const dup = await dupB;
    assert.equal(dup, null, "لا بث ثاني");
    assert.equal(ack.id, first.id, "ACK يعيد معرف الرسالة الأصلية");
  });

  test("الرمز المعطل/المزور يُرفض بصمت — لا رسالة تُحفظ", async () => {
    const histBefore = await api(`/api/conversations/${A.convId}/messages`, { token: A.token });
    const maxIdBefore = Math.max(...histBefore.data.messages.map((m) => m.id));
    A.socket.emit("message", { tk: "ff" + "0".repeat(30), ciphertext: "WA==", iv: "aXY=", key_version: 1 });
    A.socket.emit("message", { tk: "../etc/passwd", ciphertext: "WA==", iv: "aXY=", key_version: 1 });
    A.socket.emit("message", { ciphertext: "WA==", iv: "aXY=", key_version: 1 }); // بلا توجيه إطلاقًا
    await new Promise((r) => setTimeout(r, 400));
    const histAfter = await api(`/api/conversations/${A.convId}/messages`, { token: A.token });
    const maxIdAfter = Math.max(...histAfter.data.messages.map((m) => m.id));
    assert.equal(maxIdAfter, maxIdBefore, "لم تُحفظ رسائل من رموز معطلة");
  });

  test("إيقاف الخادم وتنظيف المقابس", async () => {
    try { A.socket.disconnect(); B.socket.disconnect(); } catch { /* */ }
    if (child) { child.kill(); await new Promise((r) => { child.on("exit", r); setTimeout(r, 1500); }); }
    assert.ok(true);
  });
});
