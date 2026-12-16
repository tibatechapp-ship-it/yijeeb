"use strict";
/* ============================================================
   الجولة البحثية — دروس المشاريع مفتوحة المصدر بتحكم إيجابي لا انتظار أعمى:
   1) وحدة enc3 — ربط اسم الملف بالبصمة بـAAD (درس AWS Encryption SDK):
      دورة كاملة بالاسم الصحيح، إعادة الوسام باسم آخر تُرفض، ترويسة محرّرة
      تُرفض، خلط محتوى ملفين تحت اسم واحد يُرفض، enc2 القديم يبقى مقروءًا،
      enc3 بلا سياق مستدعي يُرفض.
   2) تكامل حي — التدوير المضمون عند تغيّر العضوية (درس MLS RFC 9420 /
      Sender-Keys): الخادم أعمى لا يلف مفتاحًا لكنه يرفع علم «تدوير مطلوب»،
      الإزالة ترفعه والمغادرة ترفعه، وأول تدوير ناجح يمحوه ويرفع الإصدار —
      فلا يعود المُزال/المغادر يقرأ ما بعده ببقاءٍ صامت على الإصدار نفسه.
   ============================================================ */
const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { spawn } = require("child_process");

// ===== 1) وحدة: enc3 — سياق الملف مربوط بالبصمة =====
const enc = require("../db-encryption");

describe("enc3 — ربط اسم الملف بالبصمة (AAD)", () => {
  const key = crypto.createSecretKey(crypto.randomBytes(32));
  const buf = Buffer.from("محتوى صادرات الوكيل", "utf8");

  test("دورة كاملة بالاسم الصحيح تعيد الأصل", () => {
    const ct = enc.encryptBuffer(key, buf, "exp_ab12.json");
    assert.ok(ct.toString("utf8").startsWith("enc3:"), "الصيغة الجديدة تُكتب");
    assert.equal(enc.decryptBuffer(key, ct, "exp_ab12.json").toString("utf8"), buf.toString("utf8"));
  });

  test("تحكم معكوس: إعادة الوسام باسم آخر تُرفض — العيب القديم مثبت", () => {
    const ct = enc.encryptBuffer(key, buf, "exp_ab12.json");
    assert.throws(() => enc.decryptBuffer(key, ct, "exp_other.json"), /إعادة وسام/);
  });

  test("تحكم معكوس: ترويسة محرّرة لا تنجح — AAD من المستدعي لا الترويسة", () => {
    const ct = enc.encryptBuffer(key, buf, "exp_ab12.json");
    // الترويسة (enc3:name:) خارج البصمة — مهاجم يحررها ثم يطلب الفك بالاسم الصحيح
    // فيرمي: إما رفض الوسام الصريح أو كسر البصمة على AAD المستدعي الثابت
    const parts = ct.toString("utf8").split(":"); // [enc3, name, iv, ct, tag]
    const fake = Buffer.from("exp_fake.json", "utf8").toString("base64url");
    const edited = Buffer.from([parts[0], fake, parts[2], parts[3], parts[4]].join(":"), "utf8");
    assert.throws(() => enc.decryptBuffer(key, edited, "exp_ab12.json"));
  });

  test("تحكم معكوس: خلط محتوى ملفين تحت اسم واحد يُرفض (AAD)", () => {
    const a = enc.encryptBuffer(key, Buffer.from("أ", "utf8"), "same.json");
    const b = enc.encryptBuffer(key, Buffer.from("ب", "utf8"), "same.json");
    const pa = a.toString("utf8").split(":"); // [enc3, name, iv, ct, tag]
    const pb = b.toString("utf8").split(":");
    const mixed = Buffer.from([pa[0], pa[1], pa[2], pb[3], pa[4]].join(":"), "utf8");
    assert.throws(() => enc.decryptBuffer(key, mixed, "same.json"));
  });

  test("enc2 القديم يبقى مقروءًا (توافق خلفي) ولا يُكتب جديدًا", () => {
    const ct = enc.encryptBuffer(key, buf); // بلا اسم = enc2 كما كان
    assert.ok(ct.toString("utf8").startsWith("enc2:"));
    assert.equal(enc.decryptBuffer(key, ct).toString("utf8"), buf.toString("utf8"));
    assert.equal(enc.decryptBuffer(key, ct, "any.json").toString("utf8"), buf.toString("utf8"));
  });

  test("enc3 بلا اسم مستدعي يُرفض — ملف مربوط بسياق لا يُفك بلا سياقه", () => {
    const ct = enc.encryptBuffer(key, buf, "exp_ab12.json");
    assert.throws(() => enc.decryptBuffer(key, ct), /سياق/);
  });

  test("بلا مفتاح: مرور مباشر كما هو (وضع الاختبارات)", () => {
    const plain = Buffer.from("صريح", "utf8");
    assert.equal(enc.encryptBuffer(null, plain, "n.json").toString("utf8"), "صريح");
    assert.equal(enc.decryptBuffer(null, plain, "n.json").toString("utf8"), "صريح");
  });
});

// ===== 2) تكامل حي: التدوير المضمون عند تغيّر العضوية =====
const PORT = 3254;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-oss-"));
let child = null;

function wait(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function api(p, { method = "POST", token = null, body = null } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const r = await fetch(BASE + p, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const data = await r.json().catch(() => ({}));
  return { status: r.status, data };
}

const { generateKeyPairSync } = require("crypto");
// مفتاح عام حقيقي مميز لكل مستخدم — العنوان مشتق من المفتح فالمكرر يُرفض 409
function genPubB64() {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const der = publicKey.export({ type: "spki", format: "der" });
  return der.subarray(der.length - 65).toString("base64");
}

const A = { u: "ra" + crypto.randomBytes(3).toString("hex"), p: "Passw0rd!x1" };
const B = { u: "rb" + crypto.randomBytes(3).toString("hex"), p: "Passw0rd!x2" };
const Cc = { u: "rc" + crypto.randomBytes(3).toString("hex"), p: "Passw0rd!x3" };
let gid = 0;

before(async () => {
  child = spawn(process.execPath, [path.join(__dirname, "..", "server.js")], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "x".repeat(32), PUSH_BATCH_MS: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", () => {});
  child.stderr.on("data", () => {});
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + "/health"); if (r.ok) break; } catch { /* */ }
    await wait(100);
  }
  const ra = await api("/api/auth/register", { body: { username: A.u, password: A.p, publicKey: genPubB64() } });
  const rb = await api("/api/auth/register", { body: { username: B.u, password: B.p, publicKey: genPubB64() } });
  const rc = await api("/api/auth/register", { body: { username: Cc.u, password: Cc.p, publicKey: genPubB64() } });
  for (const [x, r] of [[A, ra], [B, rb], [Cc, rc]]) {
    assert.equal(r.status, 200, "تسجيل " + x.u);
    x.id = r.data.user.id; x.token = r.data.token;
  }
  const conv = await api("/api/conversations", { token: A.token, body: { type: "group", name: "بحث", members: [B.u, Cc.u] } });
  assert.equal(conv.status, 200, "إنشاء المجموعة");
  gid = conv.data.id;
});

after(() => { try { child && child.kill(); } catch { /* */ } });

function entriesFor(ids) {
  return ids.map((uid) => ({ userId: uid, wrapped_key: "d" + crypto.randomBytes(4).toString("hex"), iv: "aXY=" }));
}

describe("التدوير المضمون عند تغيّر العضوية (MLS/Sender-Keys)", () => {
  test("قبل أي تغيّر: العلم ساكن والإصدار 1", async () => {
    const st = await api(`/api/conversations/${gid}/key-state`, { method: "GET", token: A.token });
    assert.equal(st.status, 200);
    assert.equal(st.data.rotation_pending, false);
    assert.equal(st.data.current, 1);
  });

  test("إزالة عضو ترفع العلم — «المُزال كان يعرف المفتاح الحالي»", async () => {
    const rm = await api(`/api/conversations/${gid}/members/${B.id}`, { method: "DELETE", token: A.token });
    assert.equal(rm.status, 200);
    const st = await api(`/api/conversations/${gid}/key-state`, { method: "GET", token: A.token });
    assert.equal(st.data.rotation_pending, true, "العلم مرفوع بعد الإزالة");
    assert.equal(st.data.current, 1, "الخادم لا يلف مفتاحًا — أعمى حرفيًا، العملاء يدوّرون");
  });

  test("أول تدوير بعد الإزالة يمحي العلم ويرفع الإصدار", async () => {
    const bulk = await api(`/api/conversations/${gid}/group-key/bulk`, { token: A.token, body: { entries: entriesFor([A.id, Cc.id]), key_version: 2 } });
    assert.equal(bulk.status, 200);
    const st = await api(`/api/conversations/${gid}/key-state`, { method: "GET", token: A.token });
    assert.equal(st.data.rotation_pending, false, "العلم انمحى بالتدوير الناجح");
    assert.equal(st.data.current, 2);
    // المُزال لا يملك ملفوفًا للإصدار الجديد — أُزيلت ملفوفاته قبلها أيضًا
    const mine = await api(`/api/conversations/${gid}/group-key`, { method: "GET", token: B.token });
    assert.notEqual(mine.status, 200, "المُزال لم يعد عضوًا");
  });

  test("المغادرة الطوعية ترفع العلم أيضًا — تغيّر عضوية بتغيّره", async () => {
    const lv = await api(`/api/conversations/${gid}/leave`, { method: "POST", token: Cc.token, body: {} });
    assert.equal(lv.status, 200);
    const st = await api(`/api/conversations/${gid}/key-state`, { method: "GET", token: A.token });
    assert.equal(st.data.rotation_pending, true, "المغادر كان يعرف المفتاح الحالي");
    const bulk = await api(`/api/conversations/${gid}/group-key/bulk`, { token: A.token, body: { entries: entriesFor([A.id]), key_version: 3 } });
    assert.equal(bulk.status, 200);
    const st2 = await api(`/api/conversations/${gid}/key-state`, { method: "GET", token: A.token });
    assert.equal(st2.data.rotation_pending, false, "وأول تدوير بعده يمحيه");
    assert.equal(st2.data.current, 3);
  });
});
