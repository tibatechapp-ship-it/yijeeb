const path = require("path");
const fs = require("fs");
const enc = require("./db-encryption");

// node:sqlite — متاح في Node 22.13+ بدون علامات
let DatabaseSync;
try {
  ({ DatabaseSync } = require("node:sqlite"));
} catch (e) {
  console.error("FATAL: node:sqlite غير متاح. تحتاج Node 22.13+");
  process.exit(1);
}

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "..", "data");
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

const dbPath = path.join(DATA_DIR, "yijeeb.db");
const db = new DatabaseSync(dbPath);

db.exec("PRAGMA journal_mode = WAL");
db.exec("PRAGMA synchronous = NORMAL");
db.exec("PRAGMA foreign_keys = ON");

// ===== المخطط =====
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL COLLATE NOCASE,
  email TEXT UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  public_key TEXT,
  locale TEXT DEFAULT 'ar',
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS conversations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL CHECK(type IN ('dm','group','channel')),
  name TEXT,
  description TEXT,
  owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  current_key_version INTEGER DEFAULT 1,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS conversation_members (
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT DEFAULT 'member',
  joined_at INTEGER NOT NULL,
  last_read_id INTEGER DEFAULT 0,
  PRIMARY KEY (conversation_id, user_id)
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE SET NULL,
  type TEXT DEFAULT 'text',
  ciphertext TEXT NOT NULL,
  iv TEXT NOT NULL,
  ephemeral_ttl INTEGER DEFAULT 0,
  time INTEGER NOT NULL,
  key_version INTEGER DEFAULT 1,
  attachment_id TEXT,
  deleted INTEGER DEFAULT 0,
  edited_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_msg_conv_time ON messages(conversation_id, time DESC);
CREATE TABLE IF NOT EXISTS group_keys (
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  wrapped_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  wrapped_key TEXT NOT NULL,
  iv TEXT NOT NULL,
  key_version INTEGER DEFAULT 1,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (conversation_id, user_id)
);
CREATE TABLE IF NOT EXISTS attachments (
  id TEXT PRIMARY KEY,
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  uploader_id INTEGER NOT NULL REFERENCES users(id) ON DELETE SET NULL,
  size_bytes INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_att_conv ON attachments(conversation_id);
CREATE TABLE IF NOT EXISTS stories (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ciphertext TEXT NOT NULL,
  iv TEXT NOT NULL,
  type TEXT DEFAULT 'text',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS story_views (
  story_id INTEGER NOT NULL REFERENCES stories(id) ON DELETE CASCADE,
  viewer_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  viewed_at INTEGER NOT NULL,
  PRIMARY KEY (story_id, viewer_id)
);
CREATE TABLE IF NOT EXISTS key_backups (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  ciphertext TEXT NOT NULL,
  iv TEXT NOT NULL,
  salt TEXT NOT NULL,
  iterations INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS device_tokens (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  platform TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_token_user ON device_tokens(user_id);
CREATE TABLE IF NOT EXISTS db_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mfa_secrets (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  secret TEXT NOT NULL,
  enabled INTEGER DEFAULT 0,
  recovery TEXT,
  created_at INTEGER NOT NULL
);
`);

// ترحيل H-05: إصدار الرموز — تغيير كلمة المرور يرفع الإصدار فتُرفض كل الجلسات القديمة
// (IF NOT EXISTS غير مدعوم في ALTER TABLE — نُلتهم الخطأ إذا كان العمود موجودًا)
try { db.exec("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0"); }
catch (e) { /* العمود موجود مسبقًا — لا شيء */ }

// ===== التقنية 2: عمود العنوان المشتق من المفتاح العام (YJ-XXXX-XXXX-XXXX) =====
const { deriveAddress, normalizeAddress } = require("./address");
// SQLite لا يدعم ADD COLUMN ... UNIQUE — يُضاف العمود ثم فهرس فريد منفصل
try { db.exec("ALTER TABLE users ADD COLUMN address TEXT"); }
catch (e) { /* العمود موجود مسبقًا */ }
db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_address ON users(address)");
// سدّ العناوين المفقودة للمستخدمين القدامى (تعارض = مفتاح مسجل مرتين → يُترك فارغًا ويُسجل)
try {
  const orphans = db.prepare("SELECT id, public_key FROM users WHERE address IS NULL AND public_key IS NOT NULL").all();
  for (const u of orphans) {
    try {
      db.prepare("UPDATE users SET address = ? WHERE id = ? AND address IS NULL").run(deriveAddress(u.public_key), u.id);
    } catch (e) {
      console.error("[db] تعذر اشتقاق عنوان للمستخدم", u.id, "— مفتاح مكرر؟", e.message);
    }
  }
} catch (e) { console.error("[db] ترحيل العناوين فشل:", e.message); }

// ===== التشفير أثناء السكون (encryption-at-rest) =====
// YIJEEB_DB_PASSWORD → PBKDF2-SHA256 600k → AES-256-GCM على كل الأعمدة الحساسة.
// علامة enc_marker في db_meta تُفك عند كل فتح للتأكد من كلمة المرور —
// خاطئة = رفض فتح قاعدة البيانات برسالة واضحة (بديل PRAGMA key في SQLCipher).
function getMeta(k) {
  const row = db.prepare("SELECT value FROM db_meta WHERE key = ?").get(k);
  return row ? row.value : undefined;
}
function setMeta(k, v) {
  db.prepare("INSERT INTO db_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(k, v);
}

const DB_PASSWORD = process.env.YIJEEB_DB_PASSWORD || "";
const encMarker = getMeta("enc_marker");

let atRest = enc.passthrough;
if (encMarker) {
  // قاعدة مشفرة سابقًا — كلمة المرور إلزامية وصحيحة وإلا رُفض الفتح
  if (!DB_PASSWORD) {
    throw new Error("قاعدة البيانات مشفرة بكلمة مرور — عيّن YIJEEB_DB_PASSWORD ثم أعد التشغيل");
  }
  const key = enc.deriveKey(DB_PASSWORD, getMeta("enc_salt"));
  let markerOk = false;
  try { markerOk = enc.decryptValue(key, encMarker) === enc.MARKER_PLAINTEXT; } catch { /* خاطئة */ }
  if (!markerOk) {
    throw new Error("كلمة مرور قاعدة البيانات (YIJEEB_DB_PASSWORD) خاطئة — تعذر فك علامة التحقق");
  }
  atRest = enc.makeFieldCipher(key);
  console.log("[db] التشفير أثناء السكون مُتحقق — فُتحت القاعدة بالمفتاح الصحيح");
} else if (DB_PASSWORD) {
  // تفعيل جديد: ملح + علامة تحقق. الصفوف النصية القديمة تبقى مقروءة (توافق خلفي)
  // حتى تُعاد كتابتها مشفرة عبر scripts/migrate-db-encryption.js
  const salt = enc.newSaltB64();
  const key = enc.deriveKey(DB_PASSWORD, salt);
  setMeta("enc_salt", salt);
  setMeta("enc_marker", enc.encryptValue(key, enc.MARKER_PLAINTEXT));
  atRest = enc.makeFieldCipher(key);
  console.log("[db] التشفير أثناء السكون مُفعّل الآن (AES-256-GCM · PBKDF2-SHA256 600k)");
}

// ===== استعلامات جاهزة =====
const stmts = {
  insertMessage: db.prepare(
    `INSERT INTO messages (conversation_id, sender_id, type, ciphertext, iv, ephemeral_ttl, time, key_version, attachment_id)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ),
  history: db.prepare(
    `SELECT id, conversation_id AS conversationId, sender_id AS senderId,
            (SELECT username FROM users WHERE id = m.sender_id) AS senderName,
            type, ciphertext, iv, ephemeral_ttl, time, key_version, attachment_id AS attachmentId,
            deleted, edited_at
     FROM messages m
     WHERE conversation_id = ?
       AND (m.ephemeral_ttl = 0 OR (m.time + m.ephemeral_ttl * 1000) > ?)
     ORDER BY time DESC, id DESC LIMIT ?`
  ),
  lastMsgId: db.prepare(`SELECT MAX(id) AS m FROM messages WHERE conversation_id = ?`),
  countMsgs: db.prepare(`SELECT COUNT(*) AS c FROM messages`),
  countUsers: db.prepare(`SELECT COUNT(*) AS c FROM users`),
  countConvs: db.prepare(`SELECT COUNT(*) AS c FROM conversations`),
  countMsgs24h: db.prepare(`SELECT COUNT(*) AS c FROM messages WHERE time > ?`),
  findUserByUsername: db.prepare(`SELECT * FROM users WHERE username = ?`),
  findUserById: db.prepare(`SELECT id, username, email, locale, public_key, address, created_at, token_version FROM users WHERE id = ?`),
  findUserByAddress: db.prepare(`SELECT id, username, public_key, address, locale, created_at FROM users WHERE address = ?`),
  insertUser: db.prepare(
    `INSERT INTO users (username, password_hash, public_key, address, locale, created_at) VALUES (?, ?, ?, ?, ?, ?)`
  ),
  updatePublicKey: db.prepare(`UPDATE users SET public_key = ?, address = ? WHERE id = ?`),
  updatePassword: db.prepare(`UPDATE users SET password_hash = ? WHERE id = ?`),
  convById: db.prepare(`SELECT * FROM conversations WHERE id = ?`),
  insertConv: db.prepare(
    `INSERT INTO conversations (type, name, owner_id, created_at) VALUES (?, ?, ?, ?)`
  ),
  addMember: db.prepare(
    `INSERT INTO conversation_members (conversation_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)`
  ),
  removeMember: db.prepare(`DELETE FROM conversation_members WHERE conversation_id = ? AND user_id = ?`),
  isMember: db.prepare(`SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?`),
  memberRole: db.prepare(`SELECT role FROM conversation_members WHERE conversation_id = ? AND user_id = ?`),
  // قائمة المحادثات مع عدّاد غير المقروء + آخر نشاط + بيانات الطرف في DM
  convList: db.prepare(`
    SELECT c.id, c.type, c.name, c.owner_id AS ownerId, c.created_at AS createdAt, c.current_key_version AS keyVersion,
           (SELECT COUNT(*) FROM conversation_members WHERE conversation_id = c.id) AS members,
           (SELECT MAX(time) FROM messages WHERE conversation_id = c.id) AS lastTime,
           (SELECT COUNT(*) FROM messages m
             WHERE m.conversation_id = c.id AND m.id > cm.last_read_id AND m.sender_id != cm.user_id) AS unread,
           (SELECT u2.id FROM conversation_members cm2 JOIN users u2 ON u2.id = cm2.user_id
             WHERE cm2.conversation_id = c.id AND cm2.user_id != ? LIMIT 1) AS peerId,
           (SELECT u2.username FROM conversation_members cm2 JOIN users u2 ON u2.id = cm2.user_id
             WHERE cm2.conversation_id = c.id AND cm2.user_id != ? LIMIT 1) AS peerUsername,
           (SELECT u2.public_key FROM conversation_members cm2 JOIN users u2 ON u2.id = cm2.user_id
             WHERE cm2.conversation_id = c.id AND cm2.user_id != ? LIMIT 1) AS peerPublicKey,
           (SELECT u2.address FROM conversation_members cm2 JOIN users u2 ON u2.id = cm2.user_id
             WHERE cm2.conversation_id = c.id AND cm2.user_id != ? LIMIT 1) AS peerAddress
    FROM conversations c
    JOIN conversation_members cm ON cm.conversation_id = c.id AND cm.user_id = ?
    ORDER BY COALESCE(lastTime, c.created_at) DESC
  `),
  membersOf: db.prepare(`
    SELECT u.id, u.username, u.public_key, u.address, cm.role, cm.joined_at
    FROM conversation_members cm JOIN users u ON u.id = cm.user_id
    WHERE cm.conversation_id = ? ORDER BY cm.joined_at ASC
  `),
  upsertGroupKey: db.prepare(`
    INSERT INTO group_keys (conversation_id, user_id, wrapped_by, wrapped_key, iv, key_version, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(conversation_id, user_id) DO UPDATE SET
      wrapped_by = excluded.wrapped_by,
      wrapped_key = excluded.wrapped_key,
      iv = excluded.iv,
      key_version = excluded.key_version,
      updated_at = excluded.updated_at
  `),
  getGroupKey: db.prepare(`
    SELECT gk.wrapped_key, gk.iv, gk.wrapped_by, gk.key_version, u.public_key AS owner_public_key
    FROM group_keys gk JOIN users u ON u.id = gk.wrapped_by
    WHERE gk.conversation_id = ? AND gk.user_id = ?
  `),
  setKeyVersion: db.prepare(`UPDATE conversations SET current_key_version = ? WHERE id = ?`),
  insertAttachment: db.prepare(
    `INSERT INTO attachments (id, conversation_id, uploader_id, size_bytes, created_at) VALUES (?, ?, ?, ?, ?)`
  ),
  getAttachment: db.prepare(`SELECT conversation_id, size_bytes FROM attachments WHERE id = ?`),
  getMessage: db.prepare(`SELECT * FROM messages WHERE id = ?`),
  deleteMessage: db.prepare(`DELETE FROM messages WHERE id = ?`),
  updateMessage: db.prepare(`UPDATE messages SET ciphertext = ?, iv = ?, edited_at = ? WHERE id = ?`),
  deleteGroupKeyForUser: db.prepare(`DELETE FROM group_keys WHERE conversation_id = ? AND user_id = ?`),
  insertStory: db.prepare(
    `INSERT INTO stories (user_id, ciphertext, iv, type, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`
  ),
  listStories: db.prepare(`
    SELECT s.id, s.user_id AS userId, u.username, s.ciphertext, s.iv, s.type,
           s.created_at AS createdAt, s.expires_at AS expiresAt
    FROM stories s JOIN users u ON u.id = s.user_id
    WHERE s.expires_at > ?
      AND (s.user_id = ? OR s.user_id IN (
            SELECT b.user_id FROM conversation_members a
            JOIN conversation_members b ON a.conversation_id = b.conversation_id
            WHERE a.user_id = ?))
    ORDER BY s.created_at DESC
  `),
  upsertKeyBackup: db.prepare(`
    INSERT INTO key_backups (user_id, ciphertext, iv, salt, iterations, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(user_id) DO UPDATE SET
      ciphertext = excluded.ciphertext,
      iv = excluded.iv,
      salt = excluded.salt,
      iterations = excluded.iterations,
      created_at = excluded.created_at
  `),
  getKeyBackup: db.prepare(`SELECT ciphertext, iv, salt, iterations, created_at FROM key_backups WHERE user_id = ?`),
  deleteKeyBackup: db.prepare(`DELETE FROM key_backups WHERE user_id = ?`),
  upsertDeviceToken: db.prepare(`
    INSERT INTO device_tokens (token, user_id, platform, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(token) DO UPDATE SET user_id = excluded.user_id, updated_at = excluded.updated_at
  `),
  deleteDeviceToken: db.prepare(`DELETE FROM device_tokens WHERE token = ?`),
  userTokens: db.prepare(`SELECT token FROM device_tokens WHERE user_id = ?`),
  bumpTokenVersion: db.prepare(`UPDATE users SET token_version = token_version + 1 WHERE id = ?`),
  getMfa: db.prepare(`SELECT user_id, secret, enabled, recovery FROM mfa_secrets WHERE user_id = ?`),
  upsertMfa: db.prepare(`
    INSERT INTO mfa_secrets (user_id, secret, enabled, recovery, created_at)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(user_id) DO UPDATE SET
      secret = excluded.secret, enabled = excluded.enabled,
      recovery = excluded.recovery, created_at = excluded.created_at
  `),
  deleteMfa: db.prepare(`DELETE FROM mfa_secrets WHERE user_id = ?`),
};

// ===== تغليف شفاف للأعمدة الحساسة =====
// كل قراءة/كتابة للأعمدة المشفرة تمر من هنا: الكتابة تُشفّر، القراءة تُفك،
// والقيم النصية القديمة (بلا بادئة enc1:) تُعاد كما هي — توافق كامل خلفي.
// الأعمدة المشفرة: messages.ciphertext/iv، stories.ciphertext/iv،
// key_backups.ciphertext/iv، group_keys.wrapped_key/iv، users.password_hash
function encRow(row, fields) {
  if (!row || !atRest.enabled) return row;
  for (const f of fields) row[f] = atRest.dec(row[f]);
  return row;
}
function encRows(rows, fields) {
  if (!atRest.enabled) return rows;
  for (const r of rows) encRow(r, fields);
  return rows;
}

const _insertMessage = stmts.insertMessage;
stmts.insertMessage = {
  run: (cid, uid, type, ct, iv, ...rest) => _insertMessage.run(cid, uid, type, atRest.enc(ct), atRest.enc(iv), ...rest),
};
const _updateMessage = stmts.updateMessage;
stmts.updateMessage = { run: (ct, iv, ...rest) => _updateMessage.run(atRest.enc(ct), atRest.enc(iv), ...rest) };
const _getMessage = stmts.getMessage;
stmts.getMessage = { get: (id) => encRow(_getMessage.get(id), ["ciphertext", "iv"]) };
const _insertUser = stmts.insertUser;
stmts.insertUser = { run: (u, hash, ...rest) => _insertUser.run(u, atRest.enc(hash), ...rest) };
const _updatePassword = stmts.updatePassword;
stmts.updatePassword = { run: (hash, id) => _updatePassword.run(atRest.enc(hash), id) };
const _findUserByUsername = stmts.findUserByUsername;
stmts.findUserByUsername = { get: (u) => encRow(_findUserByUsername.get(u), ["password_hash"]) };
const _insertStory = stmts.insertStory;
stmts.insertStory = { run: (uid, ct, iv, ...rest) => _insertStory.run(uid, atRest.enc(ct), atRest.enc(iv), ...rest) };
const _listStories = stmts.listStories;
stmts.listStories = { all: (...args) => encRows(_listStories.all(...args), ["ciphertext", "iv"]) };
const _upsertKeyBackup = stmts.upsertKeyBackup;
stmts.upsertKeyBackup = { run: (uid, ct, iv, ...rest) => _upsertKeyBackup.run(uid, atRest.enc(ct), atRest.enc(iv), ...rest) };
const _getKeyBackup = stmts.getKeyBackup;
stmts.getKeyBackup = { get: (uid) => encRow(_getKeyBackup.get(uid), ["ciphertext", "iv"]) };
const _upsertGroupKey = stmts.upsertGroupKey;
stmts.upsertGroupKey = { run: (cid, uid, by, wk, iv, ...rest) => _upsertGroupKey.run(cid, uid, by, atRest.enc(wk), atRest.enc(iv), ...rest) };
const _getGroupKey = stmts.getGroupKey;
stmts.getGroupKey = { get: (cid, uid) => encRow(_getGroupKey.get(cid, uid), ["wrapped_key", "iv"]) };
const _upsertMfa = stmts.upsertMfa;
stmts.upsertMfa = { run: (uid, secret, ...rest) => _upsertMfa.run(uid, atRest.enc(secret), ...rest) };
const _getMfa = stmts.getMfa;
stmts.getMfa = { get: (uid) => encRow(_getMfa.get(uid), ["secret"]) };

// ===== التقنية 2: البحث بالعنوان — تطبيع الإدخال قبل البحث =====
const _findUserByAddress = stmts.findUserByAddress;
stmts.findUserByAddress = { get: (a) => { const n = normalizeAddress(a); return n ? _findUserByAddress.get(n) : undefined; } };

// ===== واجهات عامة =====
function saveMessage({ conversationId, userId, type, ciphertext, iv, ephemeralTtl, time, keyVersion, attachmentId }) {
  const info = stmts.insertMessage.run(
    conversationId, userId, type || "text", ciphertext, iv, ephemeralTtl || 0, time, keyVersion || 1, attachmentId || null
  );
  return {
    id: info.lastInsertRowid, conversationId, senderId: userId,
    type: type || "text", ciphertext, iv, time,
    ephemeral_ttl: ephemeralTtl || 0, key_version: keyVersion || 1,
    attachmentId: attachmentId || null,
  };
}

function getHistory(conversationId, limit = 100) {
  // إصلاح H-03: الرسالة الزوالية المنتهية لا تُعاد أبدًا — حتى لو أعيد تشغيل الخادم
  const rows = stmts.history.all(conversationId, Date.now(), limit).reverse();
  return encRows(rows, ["ciphertext", "iv"]);
}

function stats() {
  return {
    totalUsers: stmts.countUsers.get().c,
    totalConversations: stmts.countConvs.get().c,
    totalMessages: stmts.countMsgs.get().c,
    messagesLast24h: stmts.countMsgs24h.get(Date.now() - 86400000).c,
  };
}

module.exports = {
  db, dbPath, stmts, atRest,
  saveMessage, getHistory, stats,
  close: () => { try { db.close(); } catch { /* أُغلق سابقًا */ } },
};
