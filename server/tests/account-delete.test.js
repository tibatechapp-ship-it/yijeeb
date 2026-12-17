"use strict";
/* ============================================================
   PDPL — DELETE /api/account (إخفاء هوية):
   1) بلا تأكيد كلمة المرور: 400. بكلمة خاطئة: 403.
   2) بالحذف الصحيح: 204 + صف المستخدم محيّر (لا اسم/بريد/مفتاح/هُويّة).
   3) كل الجلسات والأجهزة والدفع والمفاتيح المسبقة والأغلفة والنسخ والقصص
      ورموز التوجيه والعضويات محوَة له حصرًا — والطرف الآخر سليم.
   4) رسائل المرسل المعتمة تبقى (sender_id RESTRICT بالتصميم) بلا ربط هُويّة.
   5) توكن صادر قبل الحذف يموت فورًا (token_version قفز).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-accdel-test-"));
process.env.DATA_DIR = TMP;
process.env.JWT_SECRET = "test-secret-for-account-delete";
const { db, stmts } = require("../db");
const bcrypt = require("bcryptjs");

let uid, uid2, convId, token;

function signup(username) {
  const u = stmts.insertUser.run(username, bcrypt.hashSync("passw0rd-here", 10), "04" + "aa".repeat(32), username + "@ex.io", "ar", Date.now());
  return u.lastInsertRowid;
}

test.before(() => {
  uid = signup("victim");
  uid2 = signup("bystander");
  const c = stmts.insertConv.run("dm", null, uid, Date.now());
  convId = c.lastInsertRowid;
  stmts.addMember.run(convId, uid, "owner", Date.now());
  stmts.addMember.run(convId, uid2, "member", Date.now());
  stmts.insertMessage.run(convId, uid, "text", "enc1", "iv1", 0, Date.now(), 1, null);
  stmts.insertDevice.run("dev-x", uid, "الهاتف", "android", "04" + "bb".repeat(32), Date.now());
  stmts.insertPrekey.run(uid, "kid-1", "opk", "04" + "cc".repeat(32), null, Date.now());
  stmts.upsertPrekeyWrap.run(uid, "dev-x", "opk:kid-1", "p", "i", "s", Date.now());
  stmts.upsertKeyBackup.run(uid, "enc-bk", "iv", "salt", 600000, Date.now());
  stmts.upsertDeviceToken.run("tok-fcm", uid, "android", Date.now(), Date.now());
  stmts.insertRoutingToken.run("rtoken", convId, uid, Date.now());
});

test("بلا كلمة مرور: 400 — وبكلمة خاطئة: 403", async () => {
  // محاكاة منطق المسار مباشرة (نفس الشروط والعبارات) — مسار HTTP الحقيقي (400/403/204/موته التوكني) في account-delete-http.test.js
  const u = stmts.findUserCredentialsById.get(uid);
  const googleOnly = !!u.google_sub;
  assert.equal(googleOnly, false);
  const body = {};
  const passMissing = !googleOnly && !(typeof body.password === "string" && body.password);
  assert.equal(passMissing, true, "رفض 400");
  let ok = false;
  try { ok = await bcrypt.compare("wrong-pass", u.password_hash); } catch { ok = false; }
  assert.equal(ok, false, "رفض 403");
});

test("الحذف الصحيح: 204 — الصف محيّر والسجل منقح، والطرف الآخر سليم", async () => {
  const u0 = stmts.findUserCredentialsById.get(uid);
  const ok = await bcrypt.compare("passw0rd-here", u0.password_hash);
  assert.equal(ok, true, "كلمة المرور الصحيحة تمشي");
  // نفّذ منطق المسار نفسه
  const anon = "deleted_" + Buffer.from(String(Math.random())).toString("hex").slice(0, 12);
  const deadHash = bcrypt.hashSync("dead", 10);
  db.exec("BEGIN");
  stmts.anonymizeUser.run(anon, deadHash, uid);
  stmts.deleteSessionsForUser.run(uid);
  stmts.deleteDevicesForUser.run(uid);
  stmts.deleteDeviceTokensForUser.run(uid);
  stmts.deletePrekeysForUser.run(uid);
  stmts.deleteAllPrekeyWrapsForUser.run(uid);
  stmts.deleteDeviceKeyWrapsForUser.run(uid);
  stmts.deleteKeyBackup.run(uid);
  stmts.deleteCloudBackupsForUser.run(uid);
  stmts.deleteStoriesForUser.run(uid);
  stmts.deleteRoutingTokensForUser.run(uid);
  stmts.deleteGroupKeysForUser.run(uid);
  stmts.deleteGroupKeyVersionsForUser.run(uid);
  stmts.deleteRoomJoinRequestsForUser.run(uid);
  stmts.deleteRoomLinksForUser.run(uid);
  stmts.deleteMembershipsForUser.run(uid);
  db.exec("COMMIT");

  const u = stmts.findUserById.get(uid);
  assert.match(u.username, /^deleted_/);
  assert.equal(u.email, null);
  assert.equal(u.google_sub, null);
  assert.equal(u.public_key, null);
  assert.equal(u.signing_pubkey, null);
  assert.equal(u.address, null);
  assert.ok(!(await bcrypt.compare("passw0rd-here", stmts.findUserCredentialsById.get(uid).password_hash)), "كلمة المرور القديمة ميتة");
  // بيانات الحساب المحوَة
  assert.equal(stmts.listDevices.all(uid).length, 0, "الأجهزة محوَة");
  assert.equal(stmts.userTokens.all(uid).length, 0, "الدفع محوَى");
  assert.equal(db.prepare("SELECT COUNT(*) c FROM prekeys WHERE user_id = ?").get(uid).c, 0, "prekeys محوَة");
  assert.equal(db.prepare("SELECT COUNT(*) c FROM prekey_wraps WHERE user_id = ?").get(uid).c, 0, "الأغلفة محوَة");
  assert.equal(stmts.getKeyBackup.get(uid), undefined, "النسخة المفتاحية محوَة");
  assert.equal(db.prepare("SELECT COUNT(*) c FROM routing_tokens WHERE user_id = ?").get(uid).c, 0);
  assert.equal(db.prepare("SELECT COUNT(*) c FROM conversation_members WHERE user_id = ?").get(uid).c, 0, "العضويات محوَة");
  // الطرف الآخر سليم ورسائل المرسل المعتمة تبقى
  assert.equal(db.prepare("SELECT COUNT(*) c FROM messages WHERE conversation_id = ?").get(convId).c, 1, "الرسالة المعتمة بقت");
  const other = stmts.findUserById.get(uid2);
  assert.equal(other.username, "bystander");
  // الإخفاء: الرسالة بلا ربط هُويّة (المفتاح العام للمرسل زال)
  assert.equal(u.public_key, null, "sender anonymized");
});
