"use strict";
/* ============================================================
   W3: convListV2 — إعادة كتابة CTE للقائمة الثقيلة (مراجعة Gemini P2-1)
   العقد: تكافؤ دلالي حرفي مع العقد القديم — نفس أسماء الأعمدة، unread
   يحسب رسائل الآخرين فقط فوق last_read_id، الترتيب بآخر id ثم الأقدم
   إنشاؤًا، والطرف الآخر في DM صحيح. + ترقيم v9 وفهارسه (EXPLAIN).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawnSync, spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { validPubKey } = require("./helpers/valid-key");

function runScript(script) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-convlist-"));
  try {
    return spawnSync(process.execPath, ["-e", script], {
      cwd: path.join(__dirname, ".."),
      env: { ...process.env, DATA_DIR: tmp },
      encoding: "utf8",
      timeout: 60000,
    });
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

test("convListV2: صف لكل محادثة بحقول مكتملة وترتيب صحيح وDM بطرف صحيح", () => {
  const script = `
    const assert = require("node:assert/strict");
    const { stmts } = require("./db.js");
    (async () => {
      const mk = (name) => Number(stmts.insertUser.run(name, "$2a$04$" + "C".repeat(53), "pk", name + "-addr", "ar", Date.now()).lastInsertRowid);
      const alice = mk("cl_alice"), bob = mk("cl_bob"), carol = mk("cl_carol");
      // إنشاء محادثات عبر stmts مباشرة (بلا HTTP): dm + group
      const convId = Number(stmts.insertConv.run("dm", null, alice, Date.now()).lastInsertRowid);
      stmts.addMember.run(convId, alice, "owner", Date.now());
      stmts.addMember.run(convId, bob, "member", Date.now());
      const gid = Number(stmts.insertConv.run("group", "g1", alice, Date.now() - 1000).lastInsertRowid);
      stmts.addMember.run(gid, alice, "owner", Date.now());
      stmts.addMember.run(gid, bob, "member", Date.now());
      stmts.addMember.run(gid, carol, "member", Date.now());
      // رسائل: 3 في dm (2 من bob لِأليس، 1 من أليس)، و1 في group من bob
      const t = Date.now();
      for (let i = 0; i < 2; i++) stmts.insertMessage.run(convId, bob, "text", "ct-b" + i, "iv", 0, t + i, 1, null, null, null);
      stmts.insertMessage.run(convId, alice, "text", "ct-a", "iv", 0, t + 5, 1, null, null, null);
      stmts.insertMessage.run(gid, bob, "text", "ct-g", "iv", 0, t + 2, 1, null, null, null);
      // قائمة أليس: dm غير المقروء = 2 (رسائل bob فقط)، group = 1
      const rows = stmts.convList.all(alice, alice, alice, alice, alice);
      assert.equal(rows.length, 2);
      const dm = rows.find((r) => r.id === convId);
      const gr = rows.find((r) => r.id === gid);
      assert.ok(dm && gr);
      assert.equal(dm.members, 2);
      assert.equal(dm.unread, 2, "رسائل الطرف الآخر فقط تعد غير مقروءة");
      assert.equal(dm.peerId, bob, "طرف DM صحيح");
      assert.ok(dm.lastMsgId >= 1 && dm.lastTime > 0);
      assert.equal(gr.members, 3);
      assert.equal(gr.unread, 1);
      // الترتيب: الأحدث برسالة (أعلى id) أولًا — رسالة المجموعة أُدرجت آخرًا فأعلى رقمًا
      const top = [dm, gr].sort((a, b) => (b.lastMsgId || 0) - (a.lastMsgId || 0))[0];
      assert.equal(rows[0].id, top.id, "الأحدث رسالةً أولًا حرفيًا");
      // قائمة بوب: غير المقروء في dm = 1 (رسالة أليس)
      const rowsB = stmts.convList.all(bob, bob, bob, bob, bob);
      const dmB = rowsB.find((r) => r.id === convId);
      assert.equal(dmB.unread, 1, "بوب يرى رسالة أليس واحدة غير مقروءة");
      assert.equal(dmB.peerId, alice);
      // بلا رسائل: lastMsgId null والترتيب بالأقدم إنشاؤًا
      const eve = mk("cl_eve");
      const gid2 = Number(stmts.insertConv.run("group", "g2", eve, Date.now()).lastInsertRowid);
      stmts.addMember.run(gid2, eve, "owner", Date.now());
      const rowsE = stmts.convList.all(eve, eve, eve, eve, eve);
      assert.equal(rowsE.length, 1);
      assert.equal(rowsE[0].lastMsgId, null);
      assert.equal(rowsE[0].members, 1);
      // مراجعة 2026-12-21 (فتح الرمز): convListOne — الصف الواحد المحصور بالعضوية
      // يطابق حرفيًا صف القائمة الكاملة (نفس الأعمدة والقيم) في كل الأزواج،
      // وغير العضو بلا صف إطلاقًا — فلا يمكن أن يتباين شكل الاستجابة بين المسارين
      for (const [uidX, idX] of [[alice, convId], [bob, convId], [alice, gid], [eve, gid2]]) {
        const expected = stmts.convList.all(uidX, uidX, uidX, uidX, uidX).find((row) => row.id === idX);
        assert.ok(expected, "صف القائمة موجود للمحادثة " + idX);
        assert.deepStrictEqual(stmts.convListOne.get(uidX, idX), expected,
          "convListOne(" + uidX + "," + idX + ") مطابق لصف القائمة");
      }
      assert.equal(stmts.convListOne.get(eve, convId), undefined, "غير العضو بلا صف من convListOne");
    })().catch((e) => { console.error(e); process.exit(1); });
  `;
  const out = runScript(script);
  assert.equal(out.status, 0, out.stderr || out.stdout);
});

test("هجرة v9: فهارس الترقيم موجودة وتخدم استعلام الترقيم (EXPLAIN QUERY PLAN)", () => {
  const script = `
    const assert = require("node:assert/strict");
    const { db } = require("./db.js");
    const idx = db.prepare("SELECT name FROM sqlite_master WHERE type='index' AND name IN ('idx_msg_conv_id','idx_msg_attachment')").all();
    assert.equal(idx.length, 2, "فهرسا v9 موجودان: " + JSON.stringify(idx));
    const plan = db.prepare("EXPLAIN QUERY PLAN SELECT id FROM messages WHERE conversation_id = 1 AND id < 99 ORDER BY id DESC LIMIT 20").all();
    const detail = plan.map((p) => p.detail).join(" | ");
    assert.match(detail, /idx_msg_conv_id/, "الخطة تستخدم فهرس الترقيم: " + detail);
  const plan2 = db.prepare("EXPLAIN QUERY PLAN SELECT a.id FROM attachments a LEFT JOIN messages m ON m.attachment_id = a.id WHERE m.id IS NULL").all();
  assert.match(plan2.map((p) => p.detail).join(" | "), /idx_msg_attachment/, "فحص اليتامى مفهرس");
  `;
  const out = runScript(script);
  assert.equal(out.status, 0, out.stderr || out.stdout);
});

// ===== مراجعة 2026-12-21 (فتح الرمز): /api/conversations/by-token على HTTP حقيقي =====
// العقد الأربعة: 200 بصف مطابق لصف القائمة حرفيًا / 404 لرمز حساب آخر /
// 404 لرمز مجهول بلا إنشاء بيانات / 200 {conversation:null} للحالة اليتيمة
// (رمز محفوظ لعضو أُزيل — المغادرة لا تحذف رموز التوجيه، والعقد الحالي محفوظ)
const HTTP_PORT = 3290; // حرّة — الجرد الكامل لمنافذ الاختبارات يبتعد عن 3217-3288 و3341/3397/3398
const HTTP_BASE = `http://127.0.0.1:${HTTP_PORT}`;
const HTTP_TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-bytoken-"));
let httpChild = null;
let httpLogs = "";

const httpWait = (ms) => new Promise((r) => setTimeout(r, ms));

async function httpHealth() {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(HTTP_BASE + "/health"); if (r.ok) return; } catch { /* لم يبدأ بعد */ }
    await httpWait(100);
  }
  throw new Error("server did not start\n" + httpLogs);
}

async function api(p, { method = "POST", token = null, body = null } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const r = await fetch(HTTP_BASE + p, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const data = await r.json().catch(() => ({}));
  return { status: r.status, data };
}

before(async () => {
  httpChild = spawn(process.execPath, [path.join(__dirname, "..", "server.js")], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(HTTP_PORT), DATA_DIR: HTTP_TMP, JWT_SECRET: "bytoken-test-secret", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  httpChild.stdout.on("data", (d) => { httpLogs += d; });
  httpChild.stderr.on("data", (d) => { httpLogs += d; });
  await httpHealth();
});

after(async () => {
  if (httpChild) { try { httpChild.kill("SIGTERM"); } catch { /* */ } await httpWait(300); }
  try { fs.rmSync(HTTP_TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("by-token HTTP: 200 مطابق للقائمة + 404 لحساب آخر + 404 مجهول بلا إنشاء + 200 null لليتيمة", async () => {
  const a = await api("/api/auth/register", { body: { username: "bt_alice", password: "pass-bt-1", publicKey: validPubKey(), locale: "ar" } });
  assert.equal(a.status, 200, JSON.stringify(a.data));
  const b = await api("/api/auth/register", { body: { username: "bt_bob", password: "pass-bt-2", publicKey: validPubKey(), locale: "ar" } });
  assert.equal(b.status, 200, JSON.stringify(b.data));
  const ta = a.data.token, tb = b.data.token;
  // مجموعة: أليس مالكة وبوب عضو
  const mk = await api("/api/conversations", { token: ta, body: { type: "group", name: "bt-group", members: ["bt_bob"] } });
  assert.equal(mk.status, 200, JSON.stringify(mk.data));
  const convId = mk.data.id;
  // القائمة تنشئ رموز التوجيه بكسل — نأخذ رمز كل طرف منها
  const la = await api("/api/conversations", { method: "GET", token: ta });
  const rowA = la.data.conversations.find((r) => r.id === convId);
  assert.ok(rowA && rowA.token, "رمز أليس موجود في القائمة");
  const lb = await api("/api/conversations", { method: "GET", token: tb });
  const rowB = lb.data.conversations.find((r) => r.id === convId);
  assert.ok(rowB && rowB.token, "رمز بوب موجود في القائمة");

  // 1) صاحب الرمز: 200 وصف مطابق تمامًا لصف القائمة (نفس الأعمدة والقيم)
  const ok = await api("/api/conversations/by-token/" + rowA.token, { method: "GET", token: ta });
  assert.equal(ok.status, 200, JSON.stringify(ok.data));
  assert.deepStrictEqual(ok.data.conversation, rowA, "صف الفتح مطابق حرفيًا لصف القائمة");

  // 2) حساب آخر يستخدم رمز أليس: 404 — الرمز مقيد بالمستخدم لا بالمحادثة وحدها
  const cross = await api("/api/conversations/by-token/" + rowA.token, { method: "GET", token: tb });
  assert.equal(cross.status, 404);

  // 3) رمز مجهول: 404 دون إنشاء أي بيانات — القائمة بعده سليمة حرفيًا
  const unk = await api("/api/conversations/by-token/nonexistent-token-xyz", { method: "GET", token: ta });
  assert.equal(unk.status, 404);
  const la2 = await api("/api/conversations", { method: "GET", token: ta });
  assert.equal(la2.data.conversations.length, la.data.conversations.length, "بلا إنشاء بيانات بعد الرمز المجهول");
  assert.deepStrictEqual(la2.data.conversations.find((r) => r.id === convId), rowA);

  // 4) الحالة اليتيمة: بوب يغادر المجموعة (رمزه يبقى محفوظًا) ثم يفتح برمزه القديم
  //    → 200 و{conversation:null} حفاظًا على العقد الحالي، وأليس ما زالت تفتح طبيعيًا
  const lv = await api("/api/conversations/" + convId + "/leave", { token: tb });
  assert.equal(lv.status, 200, "بوب غادر: " + JSON.stringify(lv.data));
  assert.ok(lv.data.ok, "رد المغادرة سليم");
  const orphan = await api("/api/conversations/by-token/" + rowB.token, { method: "GET", token: tb });
  assert.equal(orphan.status, 200);
  assert.deepStrictEqual(orphan.data, { conversation: null }, "العقد: {conversation:null} لرمز محفوظ بلا عضوية");
  const ok2 = await api("/api/conversations/by-token/" + rowA.token, { method: "GET", token: ta });
  assert.equal(ok2.status, 200);
  assert.ok(ok2.data.conversation && ok2.data.conversation.id === convId, "أليس تفتح برمزها بعد مغادرة بوب");
});
