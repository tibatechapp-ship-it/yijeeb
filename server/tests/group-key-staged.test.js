"use strict";
/* ============================================================
   تدقيق التقرير الخارجي (P1) — التدوير المرحلي لمفتاح المجموعة:
   1) bulk بتغطية جزئية يرفع الإصدار لكنه لا يمسح key_rotation_pending —
      العملية لا تُعلن «مكتملة» وأعضاء بلا ملفوف باقون على المسار القديم.
   2) for-member يمسح العلم عند إكمال التغطية بلا رفع إصدار — نقطة تقارن
      تمنع سباق إصدارات متسارع.
   (تكامل على خادم حي — نفس نمط group-key-wrapper.test.js)
   ============================================================ */
const test = require("node:test");
const { validPubKey } = require("./helpers/valid-key");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const PORT = 3262;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-gkstaged-"));
const SERVER = path.join(__dirname, "..", "server.js");
let child = null;
let logs = "";

function wait(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function waitHealth() {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + "/health"); if (r.ok) return; } catch { /* */ }
    await wait(100);
  }
  throw new Error("server did not start\n" + logs);
}

async function api(p, { method = "POST", token = null, body = null } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const r = await fetch(BASE + p, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const data = await r.json().catch(() => ({}));
  return { status: r.status, data };
}

let tOwner = null, tM1 = null, tM2 = null;
let ownerU = null, m1U = null, m2U = null;
const m1Name = "staged_m1", m2Name = "staged_m2"; // أسماء الإضافة — عقد نقطة النهاية بالاسم
let convId = null;

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "gk-staged-secret-123", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
});

after(async () => {
  try { if (child) { child.kill(); await new Promise((r) => { child.on("exit", r); setTimeout(r, 1500); }); } } catch { /* */ }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("الإعداد: مالك وعضوان ومجموعة ثلاثية + تدوير كامل v2 يمسح العلم", async () => {
  const o = await api("/api/auth/register", { body: { username: "staged_owner", password: "secret123", publicKey: validPubKey() } });
  const r1 = await api("/api/auth/register", { body: { username: "staged_m1", password: "secret123", publicKey: validPubKey() } });
  const r2 = await api("/api/auth/register", { body: { username: "staged_m2", password: "secret123", publicKey: validPubKey() } });
  assert.equal(o.status, 200); assert.equal(r1.status, 200); assert.equal(r2.status, 200);
  tOwner = o.data.token; tM1 = r1.data.token; tM2 = r2.data.token;
  ownerU = o.data.user.id; m1U = r1.data.user.id; m2U = r2.data.user.id;

  const conv = await api("/api/conversations", { token: tOwner, body: { type: "group", name: "staged", members: [] } });
  assert.equal(conv.status, 200);
  convId = conv.data.id;
  // الإضافة باسم المستخدم (عقد نقطة النهاية) — نحفظ الأسماء عند التسجيل
  for (const u of [m1Name, m2Name]) {
    const add = await api(`/api/conversations/${convId}/members`, { token: tOwner, body: { username: u } });
    assert.ok([200, 201].includes(add.status), JSON.stringify(add.data));
  }

  // تدوير كامل v2 — ملفوف لكل الأعضاء الثلاثة
  const bulk = await api(`/api/conversations/${convId}/group-key/bulk`, {
    token: tOwner,
    body: { key_version: 2, entries: [
      { userId: ownerU, wrapped_key: "wk-o2", iv: "iv-o2" },
      { userId: m1U, wrapped_key: "wk-12", iv: "iv-12" },
      { userId: m2U, wrapped_key: "wk-22", iv: "iv-22" },
    ] },
  });
  assert.equal(bulk.status, 200, JSON.stringify(bulk.data));
  assert.equal(bulk.data.complete, true, "شكل main: complete=true عند التغطية الكاملة");
  assert.deepEqual(bulk.data.missingMembers, []);
  const st = await api(`/api/conversations/${convId}/key-state`, { method: "GET", token: tOwner });
  assert.equal(st.data.rotation_pending, false, "تغطية كاملة = العلم ممسوح");
});

test("تدوير v3 بتغطية جزئية (إزالة/إعادة عضو) — الإصدار يتقدم والعلم يبقى مرفوعًا", async () => {
  // تغيير عضوية يرفع العلم: إزالة m2 ثم إعادته
  const rm = await api(`/api/conversations/${convId}/members/${m2U}`, { method: "DELETE", token: tOwner });
  assert.ok([200, 204].includes(rm.status), JSON.stringify(rm.data));
  const reAdd = await api(`/api/conversations/${convId}/members`, { token: tOwner, body: { username: m2Name } });
  assert.ok([200, 201].includes(reAdd.status), JSON.stringify(reAdd.data));

  const st0 = await api(`/api/conversations/${convId}/key-state`, { method: "GET", token: tOwner });
  assert.equal(st0.data.rotation_pending, true, "تغيير العضوية رفع العلم");

  // bulk جزئي: ملفوف للمالك وm1 فقط — m2 بلا ملفوف للإصدار الجديد
  const bulk = await api(`/api/conversations/${convId}/group-key/bulk`, {
    token: tOwner,
    body: { key_version: 3, entries: [
      { userId: ownerU, wrapped_key: "wk-o3", iv: "iv-o3" },
      { userId: m1U, wrapped_key: "wk-13", iv: "iv-13" },
    ] },
  });
  assert.equal(bulk.status, 200);
  assert.equal(bulk.data.key_version, 3, "الإصدار يتقدم (الأعضاء المغلفون يشتغلون)");
  assert.equal(bulk.data.updated, 2);
  assert.equal(bulk.data.complete, false, "الخادم يصرّح بالتغطية الجزئية (شكل main)");
  assert.ok(bulk.data.missingMembers.length >= 1, "الأعضاء غير المغلفين مصرّح بهم");

  const st = await api(`/api/conversations/${convId}/key-state`, { method: "GET", token: tOwner });
  assert.equal(st.data.rotation_pending, true, "التغطية الجزئية لا تمسح العلم — العملية ليست مكتملة");
});

test("for-member يكمل التغطية ويمسح العلم بلا رفع إصدار", async () => {
  const fm = await api(`/api/conversations/${convId}/group-key/for-member`, {
    token: tOwner,
    body: { userId: m2U, wrapped_key: "wk-23", iv: "iv-23" },
  });
  assert.equal(fm.status, 200, JSON.stringify(fm.data));
  assert.equal(fm.data.coverage, "full");

  const st = await api(`/api/conversations/${convId}/key-state`, { method: "GET", token: tOwner });
  assert.equal(st.data.rotation_pending, false, "اكتمال التغطية يمسح العلم");
  assert.equal(st.data.current, 3, "بلا رفع إصدار — نقطة تقارن");
});
