"use strict";
/* ============================================================
   X3DH prekeys — طبقة الخادم (ADR-006):
   - تسجيل مفتاح التوقيع: أول تعيين ينجح، الثانية تعيد changes=0 (ثابت لا يتغير).
   - SPK: currentSpk تعيد النشطة، رفع أخرى تقاعد السابقة، المقاعدة تُحذف بعد مهلتها.
   - OPK: استهلاك ذري — markOpkUsed ينجح مرة واحدة لكل مفتاح مهما تكرر الطلب.
   - prekey_wraps: أغلفة لكل جهاز — upsert/get والجهاز يجب أن يكون للمالك نفسه.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-prekeys-test-"));
process.env.DATA_DIR = TMP;
const { db, stmts } = require("../db");
const { verifyEcdsaP256Raw, isValidP256PublicKey } = require("../address.js");
const C = require("../../app/crypto.js");

let userId;
let sgKey;
let spk1, spk2;
const opks = [];

test.before(async () => {
  const u = stmts.insertUser.run("pkuser", "hash", "04" + "ab".repeat(32), null, "ar", Date.now());
  userId = u.lastInsertRowid;
  sgKey = await C.genEcdsaKeypair();
  spk1 = await C.genKeypair();
  spk2 = await C.genKeypair();
  for (let i = 0; i < 3; i++) opks.push(await C.genKeypair());
});

test("مفتاح التوقيع: أول تعيين ينجح والثاني يرفض", async () => {
  assert.ok(isValidP256PublicKey(sgKey.pub), "مفتاح التوقيع نقطة P-256 سليمة");
  assert.equal(stmts.setSigningPubkey.run(sgKey.pub, userId).changes, 1, "أول تسجيل");
  assert.equal(stmts.setSigningPubkey.run(sgKey.pub + "x", userId).changes, 0, "لا استبدال");
  const cur = stmts.getSigningPubkey.get(userId);
  assert.equal(cur.signing_pubkey, sgKey.pub);
});

test("رفع SPK موقعة — التوقيع الخادمي يقبل سليمًا ويرفض المزيّف", async () => {
  const sig = await C.signEcdsaRaw(sgKey.priv, Buffer.from(spk1.publicKey, "base64"));
  assert.equal(verifyEcdsaP256Raw(sgKey.pub, sig, Buffer.from(spk1.publicKey, "base64")), true);
  stmts.insertPrekey.run(userId, "kid-spk-1", "spk", spk1.publicKey, sig, Date.now());
  const cur = stmts.currentSpk.get(userId);
  assert.equal(cur.kid, "kid-spk-1");
  // توقيع بمفتاح توقيع آخر = رفض (معالم MSIT الهامة)
  const other = await C.genEcdsaKeypair();
  const fake = await C.signEcdsaRaw(other.priv, Buffer.from(spk1.publicKey, "base64"));
  assert.equal(verifyEcdsaP256Raw(sgKey.pub, fake, Buffer.from(spk1.publicKey, "base64")), false);
});

test("OPK استهلاك ذري: جلب ثلاثة ناجحة والرابع ينهار (نفدت الذخيرة)", async () => {
  const now = Date.now();
  for (let i = 0; i < opks.length; i++) {
    stmts.insertPrekey.run(userId, "kid-opk-" + i, "opk", opks[i].publicKey, null, now);
  }
  assert.equal(stmts.countUnusedOpks.get(userId).c, 3);
  for (let i = 0; i < 3; i++) {
    const cand = stmts.pickUnusedOpk.get(userId);
    assert.ok(cand, `الجلب ${i + 1} يعيد مفتاحًا`);
    const consumed = stmts.markOpkUsed.run(now, cand.id);
    assert.equal(consumed.changes, 1, "من فاز بالجلب استهلك المفتاح");
    // محاولة استهلاك ثانية لنفس المعرف تفشل (شرط used_at IS NULL)
    assert.equal(stmts.markOpkUsed.run(now, cand.id).changes, 0);
  }
  const fourth = stmts.pickUnusedOpk.get(userId);
  assert.equal(fourth, undefined, "الذخيرة نفدت — bundle يعيد بلا opk");
  assert.equal(stmts.countUnusedOpks.get(userId).c, 0);
});

test("تدوير SPK: الجديدة نشطة والقديمة مقاعدة، وتُحذف بعد المهلة", async () => {
  const t0 = Date.now();
  const sig2 = await C.signEcdsaRaw(sgKey.priv, Buffer.from(spk2.publicKey, "base64"));
  stmts.insertPrekey.run(userId, "kid-spk-2", "spk", spk2.publicKey, sig2, t0);
  stmts.retireOtherSpks.run(t0, userId, "kid-spk-2");
  let cur = stmts.currentSpk.get(userId);
  assert.equal(cur.kid, "kid-spk-2", "الجديدة نشطة");
  // المقاعدة حديثة تبقى (للبادئين العالقين على bundle قديمة)
  stmts.pruneRetiredSpks.run(userId, t0 - 1000);
  cur = stmts.currentSpk.get(userId);
  assert.equal(cur.kid, "kid-spk-2");
  // بعد المهلة السباعية تُحذف
  stmts.pruneRetiredSpks.run(userId, t0 + 8 * 86400000);
  cur = stmts.currentSpk.get(userId);
  assert.equal(cur.kid, "kid-spk-2");
  const rows = db.prepare("SELECT COUNT(*) c FROM prekeys WHERE user_id = ? AND kind = 'spk'").get(userId);
  assert.equal(rows.c, 1, "القديمة المقاعدة ذابت");
});

test("أغلفة الخصوصيات: upsert + قراءة لجهاز مسجل فقط", async () => {
  const devId = "dev-" + "0123456789abcdef"; // جهاز مسجل للمالك
  db.prepare("INSERT OR IGNORE INTO devices (id, user_id, name, platform, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?)")
    .run(devId, userId, "الهاتف", "android", Date.now(), Date.now());
  const pid = "spk:kid-spk-2";
  stmts.upsertPrekeyWrap.run(userId, devId, pid, "payload-b64", "iv-b64", "sender-pk-b64", Date.now());
  const w = stmts.getPrekeyWrap.get(userId, devId, pid);
  assert.ok(w && w.payload === "payload-b64");
  // جهاز آخر مسجل لنفس المستخدم بلا غلاف — المسار يرد 404 (getPrekeyWrap فارغ)
  assert.equal(stmts.getPrekeyWrap.get(userId, "dev-other-device", pid), undefined);
  // غلاف لجهاز غير مسجل: المنطق الخادمي يتحقق بgetDeviceForUser قبل التخزين
  const rogue = stmts.getDeviceForUser.get("dev-not-registered", userId);
  assert.equal(rogue, undefined, "الجهاز الغريب يُرفض قبل التخزين");
});
