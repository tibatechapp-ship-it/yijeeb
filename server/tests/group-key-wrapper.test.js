"use strict";
/* ============================================================
   اختبار تكاملي: دورة لف/فك حقيقية لمفاتيح المجموعات عبر تدوير
   هوية المغلِّف — بند P1 (التدقيق الخارجي): كانت الاختبارات تستخدم
   قيمًا تركيبية (wrapped_key/iv مصنوعة) فلا تُثبت أن لقطة
   owner_public_key المخزّنة قابلة للاستخدام تشفيريًا فعلًا.
   العقد الحقيقي المُختبَر الآن بمبدأ العميل نفسه (app/crypto.js):
   1) generateGroupKey + wrapGroupKeyForMember(مفتاح المجموعة،
      مفتاح المالك الخاص، مفتاح العضو العام) ⇒ غلاف ECDH+AES-GCM حقيقي.
   2) بعد تدوير هوية المالك: العضو يفك الإصدار القديم بـ owner_public_key
      المُلتحَظ في الأرشيف (لا الهوية الحالية) — فقدان فك التاريخ يعني فشلًا.
   3) اللف الجديد بعد التدوير يلتقط الهوية الجديدة كلقطة، والعضو يفكها.
   4) نفي بالاتجاهين: فك الإصدار القديم بمفتاح التدوير الجديد يفشل،
      وفك الجديد بالمفتاح القديم يفشل — اللقطة ملزمة لا شكلية.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const C = require("../../app/crypto.js");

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
// أزواج مفاتيح حقيقية ECDH P-256 (شكل العميل نفسه: raw للعام، pkcs8 للخاص)
// — تُولَّد في before لأن الملف CJS ولا يقبل await بال topLevel
const OWNER_KP = { publicKey: null, privateKey: null };
const MEMBER_KP = { publicKey: null, privateKey: null };
const NEW_OWNER_KP = { publicKey: null, privateKey: null };
let groupKeyV2Raw = null, groupKeyV3Raw = null; // مقارنة فك الغلاف بالمفتاح الأصلي

before(async () => {
  Object.assign(OWNER_KP, await C.genKeypair());
  Object.assign(MEMBER_KP, await C.genKeypair());
  Object.assign(NEW_OWNER_KP, await C.genKeypair());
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

test("الإعداد: مالك وعضو حقيقيان + مجموعة + لف إصدار 2 بـ ECDH+AES-GCM حقيقي", async () => {
  const o = await api("/api/auth/register", { body: { username: "gk_owner", password: "secret123", publicKey: OWNER_KP.publicKey } });
  assert.equal(o.status, 200, "تسجيل المالك بمفتاح حقيقي");
  tOwner = o.data.token;
  const m = await api("/api/auth/register", { body: { username: "gk_member", password: "secret123", publicKey: MEMBER_KP.publicKey } });
  assert.equal(m.status, 200);
  tMember = m.data.token;
  memberId = m.data.user.id;

  const conv = await api("/api/conversations", { token: tOwner, body: { type: "group", name: "لقطة", members: ["gk_member"] } });
  assert.equal(conv.status, 200);
  convId = conv.data.id;

  // دورة اللف الحقيقية: مفتاح مجموعة جديد + لفه للعضو بمفتاح المالك الخاص
  const groupKeyV2 = await C.generateGroupKey();
  const w1 = await C.wrapGroupKeyForMember(groupKeyV2, OWNER_KP.privateKey, MEMBER_KP.publicKey);
  assert.ok(w1.wrapped_key && w1.iv, "الغلاف حقيقي (ECDH مشترك + AES-GCM)");
  const wrap = await api(`/api/conversations/${convId}/group-key/bulk`, {
    token: tOwner,
    body: { key_version: 2, entries: [{ userId: memberId, wrapped_key: w1.wrapped_key, iv: w1.iv }] },
  });
  assert.equal(wrap.status, 200, "لف الإصدار 2 (الأول فوق الافتراضي 1)");
  groupKeyV2Raw = await C.exportAesKey(groupKeyV2);
});

test("بعد تدوير هوية المالك: العضو يفك الإصدار القديم باللقطة المخزّنة — والهوية الجديدة ترفض", async () => {
  const rot = await api("/api/auth/update-public-key", { token: tOwner, body: { publicKey: NEW_OWNER_KP.publicKey, oldPassword: "secret123" } });
  assert.equal(rot.status, 200, "تدوير الهوية");

  // العضو لم يتدور — جلسته حية، ويجلب أرشيف الإصدارات الملفوفة له
  const versions = await api(`/api/conversations/${convId}/group-key/versions?since=0`, { method: "GET", token: tMember });
  assert.equal(versions.status, 200);
  const v1 = (versions.data.versions || []).find((v) => v.keyVersion === 2);
  assert.ok(v1, "الإصدار 2 موجود في الأرشيف append-only");
  assert.equal(v1.owner_public_key, OWNER_KP.publicKey,
    "owner_public_key = لقطة وقت اللف (قبل التدوير) — الفشل هنا يعني فقدان فك التاريخ");

  // الدليل التشفيري: الغلاف المخزّن يُفك فعليًا باللقطة المخزّنة ⇒ مفتاح المجموعة الأصلي
  const unwrapped = await C.unwrapGroupKey(v1, MEMBER_KP.privateKey, v1.owner_public_key);
  assert.equal(await C.exportAesKey(unwrapped), groupKeyV2Raw,
    "فك الغلاف القديم باللقطة المخزّنة يعطي مفتاح المجموعة نفسه — اللقطة صالحة تشفيريًا لا شكليًا");

  // النفي: فك الإصدار القديم بهوية ما بعد التدوير يفشل (GCM) — لو خزّن الخادم
  // الهوية الحالية بدل اللقطة لانكسر فك التاريخ وكان هذا الاختبار يكشفه
  await assert.rejects(
    () => C.unwrapGroupKey(v1, MEMBER_KP.privateKey, NEW_OWNER_KP.publicKey),
    "الإصدار القديم لا يُفك بهوية ما بعد التدوير"
  );
});

test("اللف الجديد بعد التدوير يلتقط المفتاح الجديد — والقديم يفشل به، والسجل يبقى قابلاً للفك", async () => {
  const relogin = await api("/api/auth/login", { body: { username: "gk_owner", password: "secret123" } });
  assert.equal(relogin.status, 200);
  const tOwner2 = relogin.data.token;

  // دورة لف حقيقية ثانية بهوية ما بعد التدوير
  const groupKeyV3 = await C.generateGroupKey();
  const w2 = await C.wrapGroupKeyForMember(groupKeyV3, NEW_OWNER_KP.privateKey, MEMBER_KP.publicKey);
  const wrap2 = await api(`/api/conversations/${convId}/group-key/bulk`, {
    token: tOwner2,
    body: { key_version: 3, entries: [{ userId: memberId, wrapped_key: w2.wrapped_key, iv: w2.iv }] },
  });
  assert.equal(wrap2.status, 200, "الإصدار 3 بعد التدوير");

  const versions = await api(`/api/conversations/${convId}/group-key/versions?since=2`, { method: "GET", token: tMember });
  const v2 = (versions.data.versions || []).find((v) => v.keyVersion === 3);
  assert.ok(v2, "الإصدار 3 موجود");
  const me = await api("/api/auth/me", { method: "GET", token: tOwner2 });
  assert.equal(v2.owner_public_key, me.data.user.public_key, "لقطة الإصدار 3 = الهوية بعد التدوير");

  groupKeyV3Raw = await C.exportAesKey(groupKeyV3);
  const unwrapped3 = await C.unwrapGroupKey(v2, MEMBER_KP.privateKey, v2.owner_public_key);
  assert.equal(await C.exportAesKey(unwrapped3), groupKeyV3Raw,
    "فك الإصدار 3 باللقطة الجديدة يعطي مفتاح المجموعة الثالث");
  await assert.rejects(
    () => C.unwrapGroupKey(v2, MEMBER_KP.privateKey, OWNER_KP.publicKey),
    "الإصدار الجديد لا يُفك بهوية ما قبل التدوير — اللقطة ملزمة في الاتجاهين"
  );

  // السجل append-only يبقى قابلاً للفك بعد وجود إصدار أحدث
  const all = await api(`/api/conversations/${convId}/group-key/versions?since=0`, { method: "GET", token: tMember });
  const oldV = (all.data.versions || []).find((v) => v.keyVersion === 2);
  const unwrappedOld = await C.unwrapGroupKey(oldV, MEMBER_KP.privateKey, oldV.owner_public_key);
  assert.equal(await C.exportAesKey(unwrappedOld), groupKeyV2Raw,
    "الإصدار 2 يظل قابلاً للفك بعد وجود الإصدار 3 — لا فقدان فك التاريخ");
});
