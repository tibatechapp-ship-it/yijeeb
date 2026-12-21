"use strict";
/* ============================================================
   W5.2 (CR-004): التدوير التلقائي للمفتاح الموقّع SPK بعد 90 يومًا —
   كان الرفع مرة واحدة في عمر الحساب (P1 في السجل). اختبارات جانبين:
   - الخادم: currentSpk تعيد created_at الحقيقية (node:sqlite حقيقية).
   - العميل: سلوكي حقيقي بWebCrypto — bundle منتهي → رفع SPK جديدة موقعة
     يتحقق توقيعها؛ bundle طازج أو خادم قديم بلا spk_created_at → لا رفع.
   الكود القديم: spk_kid موجود → لا رفع أبدًا مهما قدم العمر — اختبار
   «المنتهي يُدوّر» يفشل عليه.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-spk-rotation-"));
process.env.DATA_DIR = TMP;
const { stmts } = require("../db");
const { verifyEcdsaP256Raw } = require("../address.js");
const C = require("../../app/crypto.js");

// ---------- جانب الخادم: created_at يصل مع النشطة ----------

test("CR-004-خادم: currentSpk تعيد created_at — وقاعدة SPK القديمة يبلغ عمرها معلومًا", async () => {
  const u = stmts.insertUser.run("spkrotate", "hash", "04" + "cd".repeat(32), null, "ar", Date.now());
  const userId = u.lastInsertRowid;
  const kp = await C.genKeypair();
  const sg = await C.genEcdsaKeypair(); // توقيع الحساب ECDSA — genKeypair للمزلاج لا للتوقيع
  const sig = await C.signEcdsaRaw(sg.priv, Buffer.from(kp.publicKey, "base64"));
  const bornAt = Date.now() - 91 * 24 * 3600 * 1000;
  stmts.insertPrekey.run(userId, "kid-old", "spk", kp.publicKey, sig, bornAt);
  const cur = stmts.currentSpk.get(userId);
  assert.equal(cur.kid, "kid-old");
  assert.equal(typeof cur.created_at, "number", "created_at يجب أن يصل مع الصف (كان غائبًا قبل W5.2)");
  assert.equal(cur.created_at, bornAt);
  const ageDays = (Date.now() - cur.created_at) / (24 * 3600 * 1000);
  assert.ok(ageDays > 90, "العمر المحسوب يتجاوز 90 يومًا — مرشح للتدوير");
});

// ---------- جانب العميل: التدوير بWebCrypto حقيقي ----------

globalThis.YijCrypto = C;
const YijPrekeys = require("../../app/prekeys.js");

const ls = new Map();
globalThis.localStorage = {
  getItem: (k) => (ls.has(k) ? ls.get(k) : null),
  setItem: (k, v) => ls.set(k, String(v)),
  removeItem: (k) => ls.delete(k),
};
globalThis.YijVault = { isUnlocked: () => false, get: async () => null, put: async () => {}, remove: async () => {} };

async function freshState() {
  return { myKeys: await C.genKeypair(), user: { id: 1, username: "u" }, ownDevKeys: [] };
}

function makeDeps(state, bundle) {
  const calls = [];
  const api = async (p, opts = {}) => {
    calls.push({ p, opts: opts || {} });
    if (p.startsWith("/api/prekeys/bundle?self=1")) return bundle;
    if (p.startsWith("/api/auth/devices")) return { devices: [] };
    return {};
  };
  return { calls, deps: { state, api, ensureDeviceKeypair: async () => null } };
}

function postPrekeys(calls) {
  const c = calls.find((x) => x.p === "/api/prekeys" && (x.opts.method || "GET") === "POST");
  return c ? JSON.parse(c.opts.body) : null;
}

const DAY = 24 * 3600 * 1000;

test("CR-004-عميل: SPK عمرها 91 يومًا → تدوير بSPK جديدة موقعة (الكود القديم كان يتجاهل العمر)", async () => {
  ls.clear();
  const state = await freshState();
  const { calls, deps } = makeDeps(state, { spk_kid: "kid-old", spk_created_at: Date.now() - 91 * DAY, unused_opks: 20 });
  YijPrekeys.init(deps);
  await YijPrekeys.ensureSignedPreKeys();
  const body = postPrekeys(calls);
  assert.ok(body && body.spk, "SPK منتهية → رفع جديدة");
  assert.equal(body.opks.length, 0, "الذخيرة كاملة — لا OPK جديدة، التدوير للSPK حصرًا");
  // التوقيع يتتحقق تشفيريًا بمفتاح توقيع الحساب (تحقق مستقل عن المنشئ)
  const sg = await YijPrekeys.ensureSigningKeypair();
  assert.equal(
    verifyEcdsaP256Raw(sg.pub, body.spk.sig, Buffer.from(body.spk.spki, "base64")),
    true, "التوقيع صحيح تشفيريًا"
  );
});

test("CR-004-عميل: SPK عمرها يوم واحد → لا رفع إطلاقًا (الذخيرة كاملة)", async () => {
  ls.clear();
  const state = await freshState();
  const { calls, deps } = makeDeps(state, { spk_kid: "kid-new", spk_created_at: Date.now() - 1 * DAY, unused_opks: 20 });
  YijPrekeys.init(deps);
  await YijPrekeys.ensureSignedPreKeys();
  assert.equal(postPrekeys(calls), null, "لا رفع — SPK حديثة وOPK كاملة");
});

test("CR-004-عميل: خادم قديم بلا spk_created_at → لا رفع (توافق خلفي كامل)", async () => {
  ls.clear();
  const state = await freshState();
  const { calls, deps } = makeDeps(state, { spk_kid: "kid-legacy", unused_opks: 20 });
  YijPrekeys.init(deps);
  await YijPrekeys.ensureSignedPreKeys();
  assert.equal(postPrekeys(calls), null, "غياب الحقل = لا تدوير — لا كسر لخوادم ما قبل W5.2");
});
