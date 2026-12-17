"use strict";
/* ============================================================
   اختبارات التقنية 2: العنوان المشتق من المفتاح العام (YJ-XXXX-XXXX-XXXX)
   وحدة الاختبار + تكامل HTTP حقيقي: تسجيل، بحث بالعنوان، إضافة صديق
   بالعنوان، منع الانتحال (مفتاح = حساب واحد)، دوران المفتاح يغير العنوان.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");

const { deriveAddress, normalizeAddress, isValidP256PublicKey: A_isValid, ADDRESS_RE } = require("../address");
const A = { isValidP256PublicKey: A_isValid };
const YijIdentity = require("../../app/identity.js");

/* ============ 1) وحدة الاشتقاق (الخادم) ============ */
test("الاشتقاق: حتمي وبصيغة YJ-XXXX-XXXX-XXXX", () => {
  const pk = Buffer.from("04" + "ab".repeat(64), "hex").toString("base64");
  const a1 = deriveAddress(pk);
  const a2 = deriveAddress(pk);
  assert.match(a1, ADDRESS_RE);
  assert.equal(a1, a2);
  assert.ok(a1.startsWith("YJ-"));
});

test("الاشتقاق: مفاتيح مختلفة → عناوين مختلفة، ومفتاح تالف → خطأ", () => {
  const a = deriveAddress(Buffer.from("04" + "ab".repeat(64), "hex").toString("base64"));
  const b = deriveAddress(Buffer.from("04" + "cd".repeat(64), "hex").toString("base64"));
  assert.notEqual(a, b);
  assert.throws(() => deriveAddress(""));
  assert.throws(() => deriveAddress("not-base64!!!"));
  assert.throws(() => deriveAddress(null));
});

test("التطبيع: أحرف صغيرة/فراغات تُقبل، والصيغ التالفة تُرفض", () => {
  assert.equal(normalizeAddress("yj-abcd-1234-ef01"), "YJ-ABCD-1234-EF01");
  assert.equal(normalizeAddress(" YJ-ABCD-1234-EF01 "), "YJ-ABCD-1234-EF01");
  assert.equal(normalizeAddress("YJ-ABCD-1234-EF0"), null); // 11 رقمًا
  assert.equal(normalizeAddress("alice"), null);
  assert.equal(normalizeAddress(""), null);
  assert.equal(normalizeAddress(null), null);
});

/* ============ 2) تكافؤ العميل والخادم (نفس الخوارزمية) ============ */
test("تكافؤ: YijIdentity العميل = deriveAddress الخادم لنفس المفتاح", async () => {
  const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"]);
  const raw = Buffer.from(await crypto.subtle.exportKey("raw", kp.publicKey)).toString("base64");
  const clientAddr = await YijIdentity.deriveAddress(raw);
  const serverAddr = deriveAddress(raw);
  assert.equal(clientAddr, serverAddr);
  assert.match(clientAddr, ADDRESS_RE);
});

/* ============ 3) تكامل HTTP حقيقي ============ */
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-addr-test-"));
process.env.DATA_DIR = TMP;
process.env.PORT = "0";
process.env.AGENTS_ENABLED = "0";

const { server } = require("../server.js");
const { db } = require("../db.js");

let BASE;
async function waitListening() {
  if (!server.listening) await new Promise((r) => server.once("listening", r));
  BASE = "http://127.0.0.1:" + server.address().port;
}
test.before(waitListening);

function b64(buf) { return Buffer.from(buf).toString("base64"); }
async function genPub() {
  const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"]);
  return b64(await crypto.subtle.exportKey("raw", kp.publicKey));
}
async function api(method, p, { token, body } = {}) {
  const r = await fetch(BASE + p, {
    method,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: "Bearer " + token } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: r.status, data: await r.json().catch(() => ({})) };
}
async function register(username, publicKey) {
  return api("POST", "/api/auth/register", { body: { username, password: "test-pass-123", publicKey, locale: "ar" } });
}

test("التسجيل: العنوان يُشتق على الخادم من المفتاح — والعميل يحسبه نفسه", async () => {
  const pk = await genPub();
  const r = await register("addr_alice", pk);
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.match(r.data.user.address, ADDRESS_RE);
  assert.equal(r.data.user.address, deriveAddress(pk));
  globalThis.__alice = { token: r.data.token, address: r.data.user.address, pk };
});

test("الانتحال مستحيل: مفتاح واحد = حساب واحد (حتى مع اسم مستخدم مختلف)", async () => {
  const r = await register("addr_impostor", globalThis.__alice.pk);
  assert.equal(r.status, 409);
  assert.equal(r.data.error, "public key already registered");
});

test("العميل لا يحدد العنوان — حقل address المرسل يُتجاهل تمامًا", async () => {
  const pk = await genPub();
  const r = await fetch(BASE + "/api/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: "addr_bob", password: "test-pass-123", publicKey: pk, address: "YJ-AAAA-BBBB-CCCC" }),
  });
  const data = await r.json();
  assert.equal(r.status, 200);
  assert.notEqual(data.user.address, "YJ-AAAA-BBBB-CCCC");
  assert.equal(data.user.address, deriveAddress(pk));
  assert.notEqual(data.user.address, globalThis.__alice.address);
  globalThis.__bob = { token: data.token, address: data.user.address };
});

test("البحث بالعنوان: يُرجع صاحبه، يقبل أحرفًا صغيرة، و404 للمجهول", async () => {
  const a = globalThis.__alice;
  const r1 = await api("GET", "/api/auth/users/by-address/" + a.address, { token: globalThis.__bob.token });
  assert.equal(r1.status, 200);
  assert.equal(r1.data.user.username, "addr_alice");
  assert.equal(r1.data.user.address, a.address);
  assert.equal(r1.data.user.public_key, a.pk);

  const r2 = await api("GET", "/api/auth/users/by-address/" + a.address.toLowerCase(), { token: globalThis.__bob.token });
  assert.equal(r2.status, 200);
  assert.equal(r2.data.user.username, "addr_alice");

  const r3 = await api("GET", "/api/auth/users/by-address/YJ-0000-0000-0000", { token: globalThis.__bob.token });
  assert.equal(r3.status, 404);
});

test("إضافة صديق بالعنوان: DM يُنشأ بالعنوان ويظهر الطرف وعنوانه", async () => {
  const { token: bobToken } = globalThis.__bob;
  const aliceAddr = globalThis.__alice.address;
  const c = await api("POST", "/api/conversations", { token: bobToken, body: { type: "dm", members: [aliceAddr] } });
  assert.equal(c.status, 200, JSON.stringify(c.data));

  const list = await api("GET", "/api/conversations", { token: bobToken });
  const dm = list.data.conversations.find((x) => x.id === c.data.id);
  assert.ok(dm, "المحادثة في قائمة بوب");
  assert.equal(dm.peerUsername, "addr_alice");
  assert.equal(dm.peerAddress, aliceAddr);

  // محادثة ثانية بنفس العنوان → يُفشل؟ لا: DM جديد يُنشأ لكن عضوية القديمة قائمة — الخادم يسمح (توافق)
  // الأهم: العضو موجود في المحادثة
  const mem = await api("GET", `/api/conversations/${c.data.id}/members`, { token: bobToken });
  assert.ok(mem.data.members.some((m) => m.address === aliceAddr));
  globalThis.__dm = c.data.id;
});

test("إضافة عضو لمجموعة بالعنوان: يُقبل العنوان كبديل عن الاسم", async () => {
  const pk = await genPub();
  const dave = await register("addr_dave", pk);
  const g = await api("POST", "/api/conversations", { token: globalThis.__bob.token, body: { type: "group", name: "g1", members: [] } });
  const add = await api("POST", `/api/conversations/${g.data.id}/members`, {
    token: globalThis.__bob.token, body: { username: globalThis.__alice.address },
  });
  assert.equal(add.status, 200, JSON.stringify(add.data));
  assert.equal(add.data.member.username, "addr_alice");
  assert.equal(add.data.member.address, globalThis.__alice.address);
  globalThis.__dave = dave.data;
});

test("دوران المفتاح: العنوان يتغير — القديم يموت والجديد يعمل", async () => {
  const a = globalThis.__alice;
  const oldAddr = a.address;
  const newPk = await genPub();
  const r = await api("POST", "/api/auth/update-public-key", {
    token: a.token, body: { publicKey: newPk, oldPassword: "test-pass-123" },
  });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.match(r.data.address, ADDRESS_RE);
  assert.notEqual(r.data.address, oldAddr);
  assert.equal(r.data.address, deriveAddress(newPk));

  // الرمز القديم أُبطل (token_version) — دخول جديد للحصول على رمز
  const login = await api("POST", "/api/auth/login", { body: { username: "addr_alice", password: "test-pass-123" } });
  assert.equal(login.status, 200);
  const t2 = login.data.token;
  assert.equal(login.data.user.address, r.data.address);

  const gone = await api("GET", "/api/auth/users/by-address/" + oldAddr, { token: t2 });
  assert.equal(gone.status, 404);
  const live = await api("GET", "/api/auth/users/by-address/" + r.data.address, { token: t2 });
  assert.equal(live.status, 200);
});

test.after(() => {
  try { db.close(); } catch { /* — */ }
  try { server.closeAllConnections(); server.close(); } catch { /* — */ }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* — */ }
});

/* ============ درس التحقق المستقل: المفتاح يجب أن يكون نقطة P-256 على المنحنى ============ */
test("تحقق P-256: مفاتيح صالحة تمر (raw وSPKI DER)", () => {
  const { generateKeyPairSync } = require("crypto");
  const raw = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey
    .export({ format: "jwk" });
  const x = Buffer.from(raw.x, "base64url"), y = Buffer.from(raw.y, "base64url");
  const raw65 = Buffer.concat([Buffer.from([0x04]), x, y]).toString("base64");
  assert.equal(A.isValidP256PublicKey(raw65), true, "raw 65 بايت على المنحنى");
  const der = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey
    .export({ type: "spki", format: "der" }).toString("base64");
  assert.equal(A.isValidP256PublicKey(der), true, "SPKI DER P-256 (توافق قديم)");
});
test("تحقق P-256: نقاط خارج المنحنى وأشكال عشوائية تُرفض", () => {
  const P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFFn;
  // x صالح في الحقل لكن y=1 لا يحقق المعادلة
  const xHex = "0a" + "00".repeat(31);
  const x = Buffer.from(xHex, "hex"), y = Buffer.alloc(32, 1);
  const off = Buffer.concat([Buffer.from([0x04]), x, y]).toString("base64");
  assert.equal(A.isValidP256PublicKey(off), false, "y² ≠ x³-3x+b");
  // x ≥ p (خارج الحقل)
  const bigX = Buffer.from(P.toString(16).padStart(64, "0"), "hex");
  const badField = Buffer.concat([Buffer.from([0x04]), bigX, Buffer.alloc(32, 1)]).toString("base64");
  assert.equal(A.isValidP256PublicKey(badField), false, "x خارج الحقل");
  // أشكال تالفة
  assert.equal(A.isValidP256PublicKey("A".repeat(80)), false, "النمط القديم العشوائي مرفوض");
  assert.equal(A.isValidP256PublicKey(""), false);
  assert.equal(A.isValidP256PublicKey(null), false);
  // نقطة البداية غير 0x04 بلا مسار DER
  const wrong = Buffer.concat([Buffer.from([0x02]), Buffer.alloc(64, 3)]).toString("base64");
  assert.equal(A.isValidP256PublicKey(wrong), false, "مضغوط 0x02 غير مقبول");
  // DER لمنحنى آخر (P-384) يُرفض
  const der384 = require("crypto").generateKeyPairSync("ec", { namedCurve: "secp384r1" })
    .publicKey.export({ type: "spki", format: "der" }).toString("base64");
  assert.equal(A.isValidP256PublicKey(der384), false, "منحنى غير P-256");
});
