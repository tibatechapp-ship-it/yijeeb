"use strict";
/* ============================================================
   W3: convListV2 — إعادة كتابة CTE للقائمة الثقيلة (مراجعة Gemini P2-1)
   العقد: تكافؤ دلالي حرفي مع العقد القديم — نفس أسماء الأعمدة، unread
   يحسب رسائل الآخرين فقط فوق last_read_id، الترتيب بآخر id ثم الأقدم
   إنشاؤًا، والطرف الآخر في DM صحيح. + ترقيم v9 وفهارسه (EXPLAIN).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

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
