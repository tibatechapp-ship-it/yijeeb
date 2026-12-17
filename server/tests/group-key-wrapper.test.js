"use strict";
/* ============================================================
   اختبار تكاملي: لقطة مفتاح المغلِّف في مفاتيح المجموعات
   — تدوير هوية المغلِّف (update-public-key) لا يكسر فك الأغلفة
   القديمة: getGroupKey/keyVersionsForUser تعيد wrapper_pubkey
   المُلتحَظ وقت اللف لا المفتاح الحالي بعد التدوير.
   ============================================================ */
const test = require("node:test");
const { validPubKey } = require("./helpers/valid-key");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const PORT = 3259;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-gkwrap-"));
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

let tOwner = null, tMember = null, convId = null, memberId = null;
const OWNER_PK_BEFORE = validPubKey();
const MEMBER_PK = validPubKey();

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "gk-wrap-secret-123", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
});

after(() => { try { child.kill(); } catch { /* */ } });

test("الإعداد: مالك وعضو ومجموعة + لف إصدار 1 بمفتاح المالك قبل التدوير", async () => {
  const o = await api("/api/auth/register", { body: { username: "gk_owner", password: "secret123", publicKey: OWNER_PK_BEFORE } });
  assert.equal(o.status, 200, "تسجيل المالك");
  tOwner = o.data.token;
  const m = await api("/api/auth/register", { body: { username: "gk_member", password: "secret123", publicKey: MEMBER_PK } });
  assert.equal(m.status, 200);
  tMember = m.data.token;
  memberId = m.data.user.id;

  const conv = await api("/api/conversations", { token: tOwner, body: { type: "group", name: "لقطة", members: ["gk_member"] } });
  assert.equal(conv.status, 200);
  convId = conv.data.id;

  const wrap = await api(`/api/conversations/${convId}/group-key/bulk`, {
    token: tOwner,
    body: { key_version: 2, entries: [{ userId: memberId, wrapped_key: "WK1".repeat(20), iv: "IV1".repeat(6) }] },
  });
  assert.equal(wrap.status, 200, "لف الإصدار 2 (الأول فوق الافتراضي 1)");
});

test("بعد تدوير هوية المالك: مفتاح المغلِّف في النسخة القديمة = اللقطة الأصلية لا الجديد", async () => {
  const NEW_PK = validPubKey();
  const rot = await api("/api/auth/update-public-key", { token: tOwner, body: { publicKey: NEW_PK, oldPassword: "secret123" } });
  assert.equal(rot.status, 200, "تدوير الهوية");

  // العضو لم يتدور — جلسته حية، ويجلب أرشيف الإصدارات الملفوفة له
  const versions = await api(`/api/conversations/${convId}/group-key/versions?since=0`, { method: "GET", token: tMember });
  assert.equal(versions.status, 200);
  const v1 = (versions.data.versions || []).find((v) => v.keyVersion === 2);
  assert.ok(v1, "الإصدار 2 موجود في الأرشيف append-only");
  assert.equal(v1.owner_public_key, OWNER_PK_BEFORE,
    "owner_public_key = لقطة وقت اللف (قبل التدوير) — الفشل هنا يعني فقدان فك التاريخ");
});

test("اللف الجديد بعد التدوير يلتقط المفتاح الجديد كلقطة جديدة", async () => {
  const relogin = await api("/api/auth/login", { body: { username: "gk_owner", password: "secret123" } });
  assert.equal(relogin.status, 200);
  const tOwner2 = relogin.data.token;
  const wrap2 = await api(`/api/conversations/${convId}/group-key/bulk`, {
    token: tOwner2,
    body: { key_version: 3, entries: [{ userId: memberId, wrapped_key: "WK2".repeat(20), iv: "IV2".repeat(6) }] },
  });
  assert.equal(wrap2.status, 200, "الإصدار 3 بعد التدوير");
  const versions = await api(`/api/conversations/${convId}/group-key/versions?since=2`, { method: "GET", token: tMember });
  const v2 = (versions.data.versions || []).find((v) => v.keyVersion === 3);
  assert.ok(v2, "الإصدار 3 موجود");
  const me = await api("/api/auth/me", { method: "GET", token: tOwner2 });
  assert.equal(v2.owner_public_key, me.data.user.public_key, "لقطة الإصدار 3 = الهوية بعد التدوير");
});
