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
// صلاحية ملف القاعدة: بيانات المستخدمين لا تُقرأ لكل مستخدمي النظام
try { fs.chmodSync(dbPath, 0o600); } catch { /* بعض الأنظمة */ }

db.exec("PRAGMA journal_mode = WAL");
db.exec("PRAGMA synchronous = NORMAL");
db.exec("PRAGMA foreign_keys = ON");
// P0 (مراجعة 2026-12-20): مهلة انتظار الأقفال — التزامن مع النسخ الاحتياطي أو الوكلاء
// كان يرفع SQLITE_BUSY فورًا بدل الانتظار
db.exec("PRAGMA busy_timeout = 5000");
// ملفات WAL/SHM تحمل بيانات أيضًا — نفس صلاحية الملف الرئيسي
for (const suffix of ["-wal", "-shm"]) {
  try { fs.chmodSync(dbPath + suffix, 0o600); } catch { /* قد لا يكون موجودًا */ }
}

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
  sender_id INTEGER NOT NULL REFERENCES users(id),
  type TEXT DEFAULT 'text',
  ciphertext TEXT NOT NULL,
  iv TEXT NOT NULL,
  ephemeral_ttl INTEGER DEFAULT 0,
  time INTEGER NOT NULL,
  key_version INTEGER DEFAULT 1,
  attachment_id TEXT,
  deleted INTEGER DEFAULT 0,
  edited_at INTEGER,
  expires_at INTEGER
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
-- درس المراجعة 2026-12-16 (مفاتيح المجموعات): السجل upsert كان يطمس النسخ السابقة —
-- من فاتته جلبتان (تدويران) وهو غير متصل يفقد المفتاح الملفوف لنافذة التدوير الوسطى
-- فيفقد تاريخها للأبد. جدول الإصدارات append-only يحفظ كل ملفوف لكل عضو لكل إصدار،
-- ومن فاته يجلب ما بعد آخر إصدار عنده ويفك ما لُفّ له فحسب.
CREATE TABLE IF NOT EXISTS group_key_versions (
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  wrapped_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  wrapped_key TEXT NOT NULL,
  iv TEXT NOT NULL,
  key_version INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (conversation_id, user_id, key_version)
);
CREATE TABLE IF NOT EXISTS attachments (
  id TEXT PRIMARY KEY,
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  uploader_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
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
CREATE TABLE IF NOT EXISTS story_keys (
  story_id INTEGER NOT NULL REFERENCES stories(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  wrapped_key TEXT NOT NULL,
  iv TEXT NOT NULL,
  PRIMARY KEY (story_id, user_id)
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
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER,
  user_agent TEXT DEFAULT '',
  ip TEXT DEFAULT '',
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, revoked_at);
CREATE TABLE IF NOT EXISTS totp_recovery (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at INTEGER,
  PRIMARY KEY (user_id, code_hash)
);
-- مزامنة الأجهزة (WS-3.2 الأساس): سجل لكل جهاز مسجّل لكل مستخدم.
-- المفتاح الأساسي مزدوج لأن نفس المتصفح قد يسجّل الدخول لحسابين مختلفين.
CREATE TABLE IF NOT EXISTS devices (
  id TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT DEFAULT '',
  platform TEXT DEFAULT '',
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  revoked_at INTEGER,
  PRIMARY KEY (id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_devices_user ON devices(user_id, revoked_at);
CREATE TABLE IF NOT EXISTS db_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
-- نقل المفاتيح بين الأجهزة (WS-3.2b): حمولة مغلّفة معتمة للمخدم — تشفير من
-- جهاز المالك إلى جهازه الآخر: ECDH(مفتاح جهاز المرسل، مفتاح جهاز المستقبل)
-- + AES-GCM. المخدم لا يملك أي مفتاح خاص فلا يستطيع فكها أبدًا.
CREATE TABLE IF NOT EXISTS device_key_wraps (
  device_id TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  payload TEXT NOT NULL,
  from_device_id TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (device_id, user_id)
);
-- F4-ت4: رموز توجيه معتمة لكل (محادثة، مستخدم) — Gift Wrap: المظروف الخارجي
-- لا يحمل معرف المحادثة بل رمزًا عشوائيًا لا يُشتق ولا يُشارك بين الأعضاء.
CREATE TABLE IF NOT EXISTS routing_tokens (
  token TEXT PRIMARY KEY,
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_rtoken_conv_user ON routing_tokens(conversation_id, user_id);
-- F5-ت24: سجل أحداث الجهاز — فوق بنية تعدد الأجهزة (ت9). أحداث تشغيلية
-- بلا محتوى رسائل: تسجيل/دخول/إبطال — لعرضها في لوحة إدارة الأجهزة.
CREATE TABLE IF NOT EXISTS device_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id TEXT,
  event TEXT NOT NULL,
  at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_devents_user ON device_events(user_id, at DESC);
-- F5-ت19: غرف دائمة برابط — رابط واحد نشط لكل غرفة يبني على بنية رموز
-- التوجيه (ت4): رمز عشوائي لا يُشتق، المضيف يجدّده فيموت الرابط القديم فورًا.
CREATE TABLE IF NOT EXISTS room_links (
  conversation_id INTEGER PRIMARY KEY REFERENCES conversations(id) ON DELETE CASCADE,
  token TEXT UNIQUE NOT NULL,
  owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  rotated_at INTEGER,
  revoked_at INTEGER
);
-- F5-ت19: قائمة انتظار دخول الغرفة — الطلب يعتمده المضيف يدويًا؛
-- لا انضمام صامت عبر الرابط إطلاقًا (قرار موثق في docs/design-f5-f6.md).
CREATE TABLE IF NOT EXISTS room_join_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
  created_at INTEGER NOT NULL,
  decided_at INTEGER,
  UNIQUE(conversation_id, user_id)
);
`);

// ===== التقنية 2: عمود العنوان المشتق من المفتاح العام (YJ-XXXX-XXXX-XXXX) =====
const { deriveAddress, normalizeAddress } = require("./address");
// درس W7 (2026-12-23): كل الأعمدة الهيكلية التاريخية التي كانت تُضاف هنا بنمط ALTER
// داخل try/catch «نلتهم الخطأ» — H-05 (token_version) وP0-2 (totp_secret/totp_enabled)
// وWS-3.2 (sessions.device_id) وWS-3.2b/M3.3 (device_public_key/device_pq_key) والجولة
// البحثية (key_rotation_pending) والعنوان (address + فهرسه + ملؤه الخلفي) والزوالية
// (messages.expires_at + ملؤها) وtotp_last_step — وحّدت كلها تحت الترحيل المرقم v10
// أدناه بفحص PRAGMA table_info صريح بدل التهام الخطأ، فالقاعدة الجديدة تخرج مطابقة
// للقرص من الترحيل نفسه والقديمة ترقى بأمان (استهلاك v10 وفق آلية ADR-011 الموثقة).

// ===== ترحيلات مرقّمة (PRAGMA user_version) =====
// CREATE TABLE IF NOT EXISTS لا يعدّل قواعدًا موجودة — كل تغيير هيكلي لاحق
// يُضاف هنا برقم متسلسل، ويُسجَّل الإنجاز في user_version فلا يتكرر.
const MIGRATIONS = [
  {
    v: 1,
    // WS-X: sender_id كان NOT NULL + ON DELETE SET NULL — تناقض يجعل حذف أي
    // مستخدم أرسل رسائل يفشل بخطأ قيد. النموذج الجديد: RESTRICT (حذف المرسل
    // يُرفض فشلًا صريحًا بدل غموض SET NULL مع NOT NULL).
    up(db) {
      const row = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='messages'").get();
      if (!row || !row.sql || !row.sql.includes("ON DELETE SET NULL")) return; // قاعدة جديدة أو مُصلحة
      db.exec(`
        CREATE TABLE messages_v1 (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
          sender_id INTEGER NOT NULL REFERENCES users(id),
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
        INSERT INTO messages_v1 (id, conversation_id, sender_id, type, ciphertext, iv, ephemeral_ttl, time, key_version, attachment_id, deleted, edited_at)
          SELECT id, conversation_id, sender_id, type, ciphertext, iv, ephemeral_ttl, time, key_version, attachment_id, deleted, edited_at FROM messages;
        DROP TABLE messages;
        ALTER TABLE messages_v1 RENAME TO messages;
        CREATE INDEX IF NOT EXISTS idx_msg_conv_time ON messages(conversation_id, time DESC);
      `);
    },
  },
  {
    v: 2,
    // F4-ت5: local_id لمعرف العميل — تفرد (المرسل، المعرف) يمنع تكرار الرسالة
    // عند إعادة الإرسال بعد فقدان ACK (صندوق صادر متين). الفهرس جزئي:
    // الرسائل التاريخية بلا local_id لا تتأثر.
    up(db) {
      db.exec("ALTER TABLE messages ADD COLUMN local_id TEXT");
      db.exec(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_sender_local ON messages(sender_id, local_id) WHERE local_id IS NOT NULL"
      );
    },
  },
  {
    v: 3,
    // G-1: الدخول عبر جوجل + الحفظ السحابي المشفر للمراسلات — هوية جوجل
    // (google_sub/google_email) بفهرس فريد جزئي (الفراغ مسموح للقدامى)،
    // وجدول النسخ السحابية: الخادم يخزن مغلّف AES-GCM معتمًا — العبارة
    // عند العميل حصرًا فلا يفك الخادم المحتوى أبدًا (نمط النسخة الاحتياطية المشفرة F4-ت15).
    up(db) {
      db.exec("ALTER TABLE users ADD COLUMN google_sub TEXT");
      db.exec("ALTER TABLE users ADD COLUMN google_email TEXT");
      db.exec(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_sub ON users(google_sub) WHERE google_sub IS NOT NULL"
      );
      db.exec(`
        CREATE TABLE IF NOT EXISTS cloud_backups (
          user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
          blob TEXT NOT NULL,
          size_bytes INTEGER NOT NULL,
          created_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        );
      `);
    },
  },
  {
    v: 4,
    // المرحلة 2 (تقييم الحزمة المرفوعة) — المتبقي الحقيقي من P2-1:
    // attachments.uploader_id كان NOT NULL + ON DELETE SET NULL — تناقض يجعل حذف
    // مستخدم رفع مرفقات يفشل بقيد بنيويًا. uploader_id لا يدخل في فك أي محتوى
    // (الملفات معتمة) فالسماح بـ NULL آمن؛ ومع SET NULL يبقى الملف متاحًا للمحادثة
    // بعد حذف الرافع. وsender_id تُترك RESTRICT صريحًا عمدًا (قرار WS-X الموثق:
    // حذف المرسل يُرفض بدل إخفاء الهوية خلف NULL).
    // + فهرس جزئي للاستعلام الدوري للكنس (كان مسحًا كاملًا للجدول كل 10 دقائق).
    up(db) {
      const row = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='attachments'").get();
      if (row && row.sql && row.sql.includes("uploader_id INTEGER NOT NULL REFERENCES users(id) ON DELETE SET NULL")) {
        db.exec(`
          CREATE TABLE attachments_v4 (
            id TEXT PRIMARY KEY,
            conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
            uploader_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            size_bytes INTEGER NOT NULL,
            created_at INTEGER NOT NULL
          );
          INSERT INTO attachments_v4 (id, conversation_id, uploader_id, size_bytes, created_at)
            SELECT id, conversation_id, uploader_id, size_bytes, created_at FROM attachments;
          DROP TABLE attachments;
          ALTER TABLE attachments_v4 RENAME TO attachments;
          CREATE INDEX IF NOT EXISTS idx_att_conv ON attachments(conversation_id);
        `);
        console.log("[db] attachments.uploader_id -> nullable (ON DELETE SET NULL أصبح سليمًا)");
      }
      db.exec("CREATE INDEX IF NOT EXISTS idx_msg_eph ON messages(ephemeral_ttl) WHERE ephemeral_ttl > 0");
    },
  },
  {
    v: 5,
    // جولة التحقق المستقل (2026-12-17): getGroupKey/keyVersionsForUser كانا يجلبان
    // مفتاح المغلِّف العام من users.public_key الحالي — فتدوير هوية المغلِّف
    // (update-public-key) يجعل فك كل الأغلفة القديمة فاشلًا (ECDH بمفتاح جديد).
    // العلاج: لقطة wrapper_pubkey وقت اللف في الجدولين (group_keys + الإصدار
    // append-only)، وترحيل يملؤها للموجود من المفتاح الحالي (أفضل تقدير متاح).
    up(db) {
      db.exec("ALTER TABLE group_keys ADD COLUMN wrapper_pubkey TEXT");
      db.exec("ALTER TABLE group_key_versions ADD COLUMN wrapper_pubkey TEXT");
      db.exec("UPDATE group_keys SET wrapper_pubkey = (SELECT public_key FROM users WHERE users.id = group_keys.wrapped_by) WHERE wrapper_pubkey IS NULL");
      db.exec("UPDATE group_key_versions SET wrapper_pubkey = (SELECT public_key FROM users WHERE users.id = group_key_versions.wrapped_by) WHERE wrapper_pubkey IS NULL");
    },
  },
  {
    v: 6,
    // X3DH (ADR-006): مفاتيح مسبقة موقعة لإقامة جلسات DM.
    // - prekeys: SPK (موقعة بمفتاح توقيع الحساب) + OPK (استخدام مرة واحدة — used_at
    //   يميّز المستهلكة فلا تُعاد للجلب أبدًا). kid معرف فريد يوّلد بالعميل.
    // - users.signing_pubkey: مفتاح توقيع ECDSA P-256 للحساب — يُسجل أول مرة عند
    //   رفع دفعة، ثم يثبت (أي تغيير لاحق = رفض؛ تدويره جولة لاحقة مسموّكة).
    // - prekey_wraps: خصوصيات المفاتيح ملفوفة لكل جهاز نشط للمالك (ECDP جهاز) —
    //   الخادم مخزن أغلفة فقط لا يفكها؛ أي جهاز يفتح خصوصية الجهاز الذي رفع الدفعة.
    up(db) {
      db.exec(`
        CREATE TABLE IF NOT EXISTS prekeys (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          kid TEXT NOT NULL,
          kind TEXT NOT NULL CHECK(kind IN ('spk','opk')),
          spki TEXT NOT NULL,
          sig TEXT,
          retired_at INTEGER,
          used_at INTEGER,
          created_at INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS idx_pk_user_kid ON prekeys(user_id, kid);
        CREATE INDEX IF NOT EXISTS idx_pk_fetch ON prekeys(user_id, kind, used_at);
        CREATE TABLE IF NOT EXISTS prekey_wraps (
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          device_id TEXT NOT NULL,
          pid TEXT NOT NULL,
          payload TEXT NOT NULL,
          iv TEXT NOT NULL,
          sender_pk TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          PRIMARY KEY (user_id, device_id, pid)
        );
      `);
      try { db.exec("ALTER TABLE users ADD COLUMN signing_pubkey TEXT"); } catch { /* موجود */ }
    },
  },
  {
    v: 7,
    // YJ-11 (ADR-008): توكن وصول قصير + رمز تحديث دوّار بكشف إعادة الاستخدام.
    // - refresh_tokens: الرمز الخام لا يُخزن أبدًا — id = SHA-256(token). family_id
    //   يوحّد كل دوران جلسة واحدة (كل دخول = عائلة)، وexpires_at مهلة مطلقة للعائلة
    //   (30 يومًا — الدوران لا يمددها). used_at يميّز المدوَّر: أي عودة له بعد
    //   سماحية السباق = إساءة ⇒ إبطال العائلة كلها وجلستها.
    // - tv (token_version) مختوم بالإصدار: رفع الإصدار (تغيير كلمة مرور…) يقتل
    //   العائلة عند أول محاولة تحديث حتى لو فات موقع الاستدعاء.
    up(db) {
      db.exec(`
        CREATE TABLE IF NOT EXISTS refresh_tokens (
          id TEXT PRIMARY KEY,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          family_id TEXT NOT NULL,
          session_id TEXT,
          tv INTEGER NOT NULL DEFAULT 0,
          device_id TEXT,
          created_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL,
          used_at INTEGER,
          revoked_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_rt_user ON refresh_tokens(user_id);
        CREATE INDEX IF NOT EXISTS idx_rt_family ON refresh_tokens(family_id);
        -- مراجعة 2026-12-17: sweepRefreshTokens (DELETE WHERE expires_at < ?) يعمل على كل
        -- طلب تحديث — الفهرس يجعل المسح مدفوعًا بالفهرس بدل مسح جدولي كامل.
        CREATE INDEX IF NOT EXISTS idx_rt_expires ON refresh_tokens(expires_at);
      `);
    },
  },
  {
    v: 8,
    // KWAEN-4 (DB-017/P1-1): فهارس مسارات user_id القائدة على الجداول الثلاثة
    // الساخنة — المفتاح الأساسي (conversation_id, user_id[, key_version]) لا يخدم
    // البحث بالمستخدم: كل اتصال WS وحضور وقراءة قائمة المحادثات (server.js:651,
    // 1253, 1322) وحذف الحساب (db.js:902-903) كان يمسح الجدول كاملًا.
    // استهلاك v8 المحجوز تم وفق آلية ADR-011: تحديث السجل والحارس في نفس الـPR،
    // والحجوزات الثلاث انزاحت (ZATCA→v9، دايركت→v10، درع المؤسسة→v11).
    up(db) {
      db.exec(`
        CREATE INDEX IF NOT EXISTS idx_cm_user ON conversation_members(user_id);
        CREATE INDEX IF NOT EXISTS idx_gk_user ON group_keys(user_id);
        CREATE INDEX IF NOT EXISTS idx_gkv_user ON group_key_versions(user_id);
      `);
    },
  },
  {
    v: 9,
    // W3 (مراجعة Gemini 2026-12-21): فهارس ترقيم الرسائل — historyBefore/historyAfter
    // تسأل WHERE conversation_id = ? AND id < ? ORDER BY id DESC ولا يخدمها
    // idx_msg_conv_time (time DESC) ولا المفتاح الأساسي بمفرده؛ والفهرس الجزئي
    // على attachment_id يجعل فحص يتيمة المرفقات في الكنس الدوري فوريًا بدل
    // مسح جدول الرسائل كاملًا. استهلاك v9 وفق ADR-011: السجل والحارس في نفس
    // الـPR والحجوزات انزاحت (ZATCA→v10، دايركت→v11، درع المؤسسة→v12).
    up(db) {
      db.exec(`
        CREATE INDEX IF NOT EXISTS idx_msg_conv_id ON messages(conversation_id, id DESC);
        CREATE INDEX IF NOT EXISTS idx_msg_attachment ON messages(attachment_id) WHERE attachment_id IS NOT NULL;
      `);
    },
  },
  {
    v: 10,
    // W7 (2026-12-23، درس المراجعة الشاملة — البند المؤجل ثلاث موجات): توحيد كل
    // ALTERs التاريخية المشتتة خارج المصفوفة تحت ترحيل مرقم واحد. استهلاك v10 وفق
    // آلية ADR-011 نفسها: السجل (docs/adr/ADR-011) والحارس (migration-guard) وصف
    // سجل العيوب في نفس الـPR، والحجوزات انزاحت (ZATCA→v11، دايركت→v12، درع
    // المؤسسة→v13). كل إضافة مشروطة بفحص PRAGMA table_info صريح بدل «نلتهم
    // الخطأ» — فالتكرار على قاعدة قائمة آمن، والقاعدة الجديدة تخرج مطابقة للقرص
    // من الترحيل نفسه، والملء الخلفي التاريخي يعمل مرة واحدة داخل المعاملة.
    up(db) {
      const has = (t, c) => db.prepare(`PRAGMA table_info(${t})`).all().some((x) => x.name === c);
      // ترحيل H-05: إصدار الرموز — تغيير كلمة المرور يرفع الإصدار فتُرفض كل الجلسات القديمة
      if (!has("users", "token_version")) db.exec("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0");
      // ترحيل P0-2: 2FA (TOTP) — سر مؤقت حتى التفعيل، وعلم التفعيل
      if (!has("users", "totp_secret")) db.exec("ALTER TABLE users ADD COLUMN totp_secret TEXT");
      if (!has("users", "totp_enabled")) db.exec("ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0");
      // ترحيل WS-3.2: ربط كل جلسة بجهازها — إبطال الجهاز يبطل جلساته كلها
      if (!has("sessions", "device_id")) db.exec("ALTER TABLE sessions ADD COLUMN device_id TEXT");
      // ترحيل WS-3.2b: المفتاح العام للجهاز نفسه — يُستخدم لتغليف مفاتيح الحساب بين
      // أجهزة المالك. قابل للفراغ (أجهزة سجلت قبل هذه النسخة) حتى الدخول التالي.
      if (!has("devices", "device_public_key")) db.exec("ALTER TABLE devices ADD COLUMN device_public_key TEXT");
      // M3.3: مفتاح ML-KEM-768 العام للجهاز (خام 1184 بايت b64) — بتغليفة هجينة dpqw1؛
      // مادة عامة فقط — الخاص لا يغادر الجهاز
      if (!has("devices", "device_pq_key")) db.exec("ALTER TABLE devices ADD COLUMN device_pq_key TEXT");
      // الجولة البحثية (درس MLS RFC 9420 / Sender-Keys): علم «تدوير مطلوب» يضمن
      // التدوير عند الفتح؛ الخادم أعمى: يطلب التدوير فيمحو العملاء المتعاقبون العلم
      if (!has("conversations", "key_rotation_pending")) db.exec("ALTER TABLE conversations ADD COLUMN key_rotation_pending INTEGER NOT NULL DEFAULT 0");
      // التقنية 2: عمود العنوان المشتق من المفتاح العام — SQLite لا يدعم
      // ADD COLUMN ... UNIQUE: يُضاف العمود ثم فهرس فريد منفصل
      if (!has("users", "address")) db.exec("ALTER TABLE users ADD COLUMN address TEXT");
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
      // P0 (مراجعة 2026-12-20): فصل زمن انتهاء الزوالية عن الطابع المضبب — expires_at
      // يُملأ وقت الحفظ بزمن استلام الخادم + ttl، والصفوف القديمة تُملأ بالصيغة
      // القديمة كأفضل تقدير
      if (!has("messages", "expires_at")) db.exec("ALTER TABLE messages ADD COLUMN expires_at INTEGER");
      db.prepare("UPDATE messages SET expires_at = time + ephemeral_ttl * 1000 WHERE ephemeral_ttl > 0 AND expires_at IS NULL").run();
      // W3 (مراجعة Gemini 2026-12-21): منع إعادة استخدام رمز TOTP نفسه خلال نافذته —
      // آخر خطوة مقبولة لكل مستخدم (RFC 6238 §5.2)
      if (!has("users", "totp_last_step")) db.exec("ALTER TABLE users ADD COLUMN totp_last_step INTEGER");
    },
  },
];

function runMigrations() {
  let applied = 0;
  try { applied = Number(db.prepare("PRAGMA user_version").get().user_version) || 0; } catch { applied = 0; }
  for (const m of MIGRATIONS) {
    if (m.v <= applied) continue;
    db.exec("BEGIN");
    try {
      m.up(db);
      db.exec(`PRAGMA user_version = ${m.v}`);
      db.exec("COMMIT");
      console.log(`[db] migration v${m.v} applied`);
    } catch (e) {
      db.exec("ROLLBACK");
      console.error(`[db] migration v${m.v} FAILED:`, e.message);
      throw e;
    }
  }
}
runMigrations();

// درس W7: كتلة ALTERs التاريخية التي كانت هنا (الزوالية messages.expires_at بملئها
// الخلفي، وtotp_last_step) وحّدت داخل الترحيل v10 أعلاه — فلا حساب مكرر خارج
// المصفوفة، وسلسلة user_version هي المرجع الوحيد للبنية.

// ===== التشفير أثناء السكون (تقنية 1 — encryption-at-rest) =====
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
// W3 (مراجعة Gemini 2026-12-21): تدوير مزدوج بنمط السرّين (نفس نمط تدوير JWT/ADR) —
// الجديد يُكتب به، والسابق يُفك به فقط حتى تُعاد كتابة الصفوف، والعلامة تُعاد
// كتابتها بالمفتاح الجديد تلقائيًا عند أول فتح بالسابق (شفاء ذاتي للتدوير)
const DB_PASSWORD_PREVIOUS = process.env.YIJEEB_DB_PASSWORD_PREVIOUS || "";
const encMarker = getMeta("enc_marker");

function fallbackCipher(currentKey, previousKey) {
  if (!currentKey) return enc.passthrough;
  return {
    enabled: true,
    enc: (v, ctx) => (v == null ? v : enc.encryptValue(currentKey, v, ctx)),
    dec: (v, ctx) => {
      if (v == null) return v;
      try { return enc.decryptValue(currentKey, v, ctx); }
      catch (e) {
        if (!previousKey) throw e;
        return enc.decryptValue(previousKey, v, ctx);
      }
    },
  };
}

let atRest = enc.passthrough;
if (encMarker) {
  // قاعدة مشفرة سابقًا — كلمة المرور إلزامية وصحيحة وإلا رُفض الفتح
  if (!DB_PASSWORD) {
    throw new Error("قاعدة البيانات مشفرة بكلمة مرور — عيّن YIJEEB_DB_PASSWORD ثم أعد التشغيل");
  }
  const salt = getMeta("enc_salt");
  const key = enc.deriveKey(DB_PASSWORD, salt);
  let markerOk = false;
  let markerKeyIsPrevious = false;
  let prevKey = null;
  try { markerOk = enc.decryptValue(key, encMarker) === enc.MARKER_PLAINTEXT; } catch { /* خاطئة */ }
  if (!markerOk && DB_PASSWORD_PREVIOUS) {
    try {
      prevKey = enc.deriveKey(DB_PASSWORD_PREVIOUS, salt);
      markerOk = enc.decryptValue(prevKey, encMarker) === enc.MARKER_PLAINTEXT;
      markerKeyIsPrevious = markerOk;
    } catch { /* خاطئة */ }
  }
  if (!markerOk) {
    throw new Error("كلمة مرور قاعدة البيانات (YIJEEB_DB_PASSWORD) خاطئة — تعذر فك علامة التحقق");
  }
  if (markerKeyIsPrevious) {
    setMeta("enc_marker", enc.encryptValue(key, enc.MARKER_PLAINTEXT));
    console.log("[db] تدوير مفتاح القاعدة: العلامة أعيد كتابتها بالمفتاح الجديد — شغّل scripts/migrate-db-encryption.js لإعادة تشفير الصفوف ثم أزل YIJEEB_DB_PASSWORD_PREVIOUS");
  }
  atRest = fallbackCipher(key, prevKey);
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
// مراجعة 2026-12-21 (فتح الرمز): قالب SQL واحد لقائمة المحادثات كاملة أو محادثة
// واحدة محصورة بالعضوية — المعاملان بنفس الترتيب (user_id ثم conversation_id).
function convListSql(single) {
  return `
    WITH my_convs AS (
      SELECT conversation_id, user_id, last_read_id FROM conversation_members WHERE user_id = ?${single ? " AND conversation_id = ?" : ""}
    ),
    member_counts AS (
      SELECT cm.conversation_id, COUNT(*) AS members
      FROM conversation_members cm
      JOIN my_convs mc ON mc.conversation_id = cm.conversation_id
      GROUP BY cm.conversation_id
    ),
    msg_stats AS (
      SELECT m.conversation_id,
             MAX(m.time) AS lastTime,
             MAX(m.id) AS lastMsgId,
             SUM(CASE WHEN m.id > mc.last_read_id AND m.sender_id != mc.user_id THEN 1 ELSE 0 END) AS unread
      FROM messages m
      JOIN my_convs mc ON mc.conversation_id = m.conversation_id
      GROUP BY m.conversation_id
    )
    SELECT c.id, c.type, c.name, c.owner_id AS ownerId, c.created_at AS createdAt, c.current_key_version AS keyVersion,
           COALESCE(mcnt.members, 0) AS members,
           ms.lastTime,
           ms.lastMsgId,
           COALESCE(ms.unread, 0) AS unread,
           (SELECT u2.id FROM conversation_members cm2 JOIN users u2 ON u2.id = cm2.user_id
             WHERE cm2.conversation_id = c.id AND cm2.user_id != mc.user_id LIMIT 1) AS peerId,
           (SELECT u2.username FROM conversation_members cm2 JOIN users u2 ON u2.id = cm2.user_id
             WHERE cm2.conversation_id = c.id AND cm2.user_id != mc.user_id LIMIT 1) AS peerUsername,
           (SELECT u2.public_key FROM conversation_members cm2 JOIN users u2 ON u2.id = cm2.user_id
             WHERE cm2.conversation_id = c.id AND cm2.user_id != mc.user_id LIMIT 1) AS peerPublicKey,
           (SELECT u2.address FROM conversation_members cm2 JOIN users u2 ON u2.id = cm2.user_id
             WHERE cm2.conversation_id = c.id AND cm2.user_id != mc.user_id LIMIT 1) AS peerAddress,
           (SELECT rt.token FROM routing_tokens rt
             WHERE rt.conversation_id = c.id AND rt.user_id = mc.user_id LIMIT 1) AS token
    FROM my_convs mc
    JOIN conversations c ON c.id = mc.conversation_id
    LEFT JOIN member_counts mcnt ON mcnt.conversation_id = c.id
    LEFT JOIN msg_stats ms ON ms.conversation_id = c.id
    -- الترتيب برقم آخر رسالة (متزايد حتميًا) لا بالطابع المضبّب ±5 أيام —
    -- والمحادثات بلا رسائل تأتي أخيرًا مرتبة بأقدم إنشاء.
    ORDER BY COALESCE(ms.lastMsgId, 0) DESC, c.created_at DESC
  `;
}

const stmts = {
  insertMessage: db.prepare(
    `INSERT INTO messages (conversation_id, sender_id, type, ciphertext, iv, ephemeral_ttl, time, key_version, attachment_id, local_id, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ),
  // F4-ت5: بحث dedupe بمعرف العميل — (المرسل، local_id) فريد
  findMessageByLocal: db.prepare(
    `SELECT id, conversation_id FROM messages WHERE sender_id = ? AND local_id = ?`
  ),
  // F4-ت4: رموز التوجيه
  getRoutingToken: db.prepare(
    `SELECT token FROM routing_tokens WHERE conversation_id = ? AND user_id = ?`
  ),
  insertRoutingToken: db.prepare(
    `INSERT INTO routing_tokens (token, conversation_id, user_id, created_at) VALUES (?, ?, ?, ?)`
  ),
  resolveRoutingToken: db.prepare(
    `SELECT conversation_id FROM routing_tokens WHERE token = ? AND user_id = ?`
  ),
  history: db.prepare(
    `SELECT id, conversation_id AS conversationId, sender_id AS senderId,
            (SELECT username FROM users WHERE id = m.sender_id) AS senderName,
            type, ciphertext, iv, ephemeral_ttl, time, key_version, attachment_id AS attachmentId,
            deleted, edited_at
     FROM messages m
     WHERE conversation_id = ?
       AND (m.ephemeral_ttl = 0 OR m.expires_at > ?)
     -- درس المراجعة 2026-12-16: time مضبّب (±5 أيام) — ترتيبه يبعثر الرسائل ويُفوّت صفحات؛
     -- المؤشر id فالترتيب id حصرًا ليتطابق مع historyBefore/historyAfter
     ORDER BY id DESC LIMIT ?`
  ),
  // ترقيم مؤشري (P0-5): جلب ما قبل معرّف رسالة — بلا OFFSET مكلف
  historyBefore: db.prepare(
    `SELECT id, conversation_id AS conversationId, sender_id AS senderId,
            (SELECT username FROM users WHERE id = m.sender_id) AS senderName,
            type, ciphertext, iv, ephemeral_ttl, time, key_version, attachment_id AS attachmentId,
            deleted, edited_at
     FROM messages m
     WHERE conversation_id = ?
       AND id < ?
       AND (m.ephemeral_ttl = 0 OR m.expires_at > ?)
     -- ترتيب المؤشر نفسه — بلا طابع مضبّب
     ORDER BY id DESC LIMIT ?`
  ),
  // ت9-ج: باكفيل عودة الاتصال — ما بعد معرف رسالة بترتيب تصاعدي (نفس مرشح الزوالية H-03)
  historyAfter: db.prepare(
    `SELECT id, conversation_id AS conversationId, sender_id AS senderId,
            (SELECT username FROM users WHERE id = m.sender_id) AS senderName,
            type, ciphertext, iv, ephemeral_ttl, time, key_version, attachment_id AS attachmentId,
            deleted, edited_at
     FROM messages m
     WHERE conversation_id = ?
       AND id > ?
       AND (m.ephemeral_ttl = 0 OR m.expires_at > ?)
     ORDER BY id ASC LIMIT ?`
  ),
  lastMsgId: db.prepare(`SELECT MAX(id) AS m FROM messages WHERE conversation_id = ?`),
  countMsgs: db.prepare(`SELECT COUNT(*) AS c FROM messages`),
  countUsers: db.prepare(`SELECT COUNT(*) AS c FROM users`),
  countConvs: db.prepare(`SELECT COUNT(*) AS c FROM conversations`),
  countMsgs24h: db.prepare(`SELECT COUNT(*) AS c FROM messages WHERE time > ?`),
  findUserByUsername: db.prepare(`SELECT * FROM users WHERE username = ?`),
  findUserById: db.prepare(`SELECT id, username, email, locale, public_key, address, created_at, token_version, totp_enabled, google_sub, google_email FROM users WHERE id = ?`),
  // بيانات الحذف فقط — كلمة مرور للتحقق بلا عرض أي واجهة عميلة
  findUserCredentialsById: db.prepare(`SELECT id, username, password_hash, google_sub FROM users WHERE id = ?`),
  findUserByAddress: db.prepare(`SELECT id, username, public_key, address, locale, created_at FROM users WHERE address = ?`),
  // بيانات 2FA فقط — لا تُعرض في أي واجهة عميلة
  findTotpById: db.prepare(`SELECT id, username, password_hash, totp_secret, totp_enabled, totp_last_step FROM users WHERE id = ?`),
  insertUser: db.prepare(
    `INSERT INTO users (username, password_hash, public_key, address, locale, created_at) VALUES (?, ?, ?, ?, ?, ?)`
  ),
  // G-1: حساب عبر جوجل — البريد والهوية يُسجلان مع المفتاح العام E2EE المطلوب كما في /register
  insertGoogleUser: db.prepare(
    `INSERT INTO users (username, email, google_sub, google_email, password_hash, public_key, address, locale, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ),
  // G-1: البحث بهوية جوجل أو بالبريد الموثق (الربط) — تتضمن الأعمدة الحساسة لمسار 2FA
  findUserByEmail: db.prepare(`SELECT id, username, email, locale, public_key, address, created_at, token_version, totp_enabled, totp_secret, password_hash, google_sub, google_email FROM users WHERE email = ?`),
  findUserByGoogleSub: db.prepare(`SELECT id, username, email, locale, public_key, address, created_at, token_version, totp_enabled, totp_secret, password_hash, google_sub, google_email FROM users WHERE google_sub = ?`),
  setGoogleIdentity: db.prepare(`UPDATE users SET google_sub = ?, google_email = ? WHERE id = ?`),
  // G-1: النسخة السحابية المشفرة — نسخة واحدة لكل مستخدم (الأحدث تُعوض)
  upsertCloudBackup: db.prepare(
    `INSERT INTO cloud_backups (user_id, blob, size_bytes, created_at, updated_at) VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(user_id) DO UPDATE SET blob = excluded.blob, size_bytes = excluded.size_bytes, updated_at = excluded.updated_at`
  ),
  getCloudBackup: db.prepare(`SELECT blob, size_bytes, created_at, updated_at FROM cloud_backups WHERE user_id = ?`),
  deleteCloudBackup: db.prepare(`DELETE FROM cloud_backups WHERE user_id = ?`),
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
  // المرحلة 3 (تقييم) — إدارة المجموعات: أدوار + مغادرة + تنظيف آخر عضو
  setMemberRole: db.prepare(`UPDATE conversation_members SET role = ? WHERE conversation_id = ? AND user_id = ?`),
  firstAdminOrMember: db.prepare(`SELECT user_id FROM conversation_members WHERE conversation_id = ? AND user_id != ? ORDER BY (role = 'admin') DESC, joined_at ASC LIMIT 1`),
  // P0: نقل الملكية الذري عند المغادرة — owner_id كان يبقى على المالك المغادر
  updateConvOwner: db.prepare(`UPDATE conversations SET owner_id = ? WHERE id = ?`),
  // W3: منع إعادة استخدام رمز TOTP — آخر خطوة (عداد 30 ثانية) مقبولة لكل مستخدم
  updateTotpLastStep: db.prepare(`UPDATE users SET totp_last_step = ? WHERE id = ?`),
  // W3: عائلات التحديث المرتبطة بجلسة واحدة (مسار /logout الخادمي)
  getRefreshFamiliesBySession: db.prepare(`SELECT DISTINCT family_id FROM refresh_tokens WHERE session_id = ? AND revoked_at IS NULL`),
  deleteConv: db.prepare(`DELETE FROM conversations WHERE id = ?`),
  countMembers: db.prepare(`SELECT COUNT(*) c FROM conversation_members WHERE conversation_id = ?`),
  convAttachmentIds: db.prepare(`SELECT id FROM attachments WHERE conversation_id = ?`),
  // المرحلة 2 (تقييم) — حصة التخزين لكل مستخدم
  userUsage: db.prepare(`SELECT COALESCE(SUM(size_bytes), 0) AS used FROM attachments WHERE uploader_id = ?`),
  // قائمة المحادثات مع عدّاد غير المقروء + آخر نشاط + بيانات الطرف في DM
  // W3 (مراجعة Gemini 2026-12-21): بديل convList الثقيل — 9 استعلامات فرعية
  // مترابطة لكل صف تحولت لتجميع CTE بتمريرة واحدة (المعدّلات/غير المقروء/آخر
  // رسالة مرة واحدة لكل محادثة لا لكل عمود)، والطرف الآخر استعلام فرعي واحد
  // يحفظ دلالة الصف الأصلية حرفيًا (نفس أسماء الأعمدة والترتيب).
  // مراجعة 2026-12-21 (فتح الرمز): قالب واحد convListSql للمسارين — القائمة
  // الكاملة (single=false) وصف واحد محصور بالعضوية (single=true) يخدم
  // /api/conversations/by-token — أي حقل أو حساب جديد في القائمة يصل المسارين
  // معًا، فلا يمكن أن يتباينا. محددان فقط: user_id ثم conversation_id عند single.
  convListV2: db.prepare(convListSql(false)),
  convListOne: db.prepare(convListSql(true)),
  membersOf: db.prepare(`
    SELECT u.id, u.username, u.public_key, u.address, cm.role, cm.joined_at
    FROM conversation_members cm JOIN users u ON u.id = cm.user_id
    WHERE cm.conversation_id = ? ORDER BY cm.joined_at ASC
  `),
  upsertGroupKey: db.prepare(`
    INSERT INTO group_keys (conversation_id, user_id, wrapped_by, wrapped_key, iv, wrapper_pubkey, key_version, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(conversation_id, user_id) DO UPDATE SET
      wrapped_by = excluded.wrapped_by,
      wrapped_key = excluded.wrapped_key,
      iv = excluded.iv,
      wrapper_pubkey = excluded.wrapper_pubkey,
      key_version = excluded.key_version,
      updated_at = excluded.updated_at
  `),
  getGroupKey: db.prepare(`
    SELECT gk.wrapped_key, gk.iv, gk.wrapped_by, gk.key_version,
           gk.wrapper_pubkey AS owner_public_key
    FROM group_keys gk
    WHERE gk.conversation_id = ? AND gk.user_id = ?
  `),
  // درس المراجعة 2026-12-16: إصدارات المفاتيح append-only — لا تعديل ولا حذف إلا بموت المحادثة
  insertKeyVersion: db.prepare(`
    INSERT OR IGNORE INTO group_key_versions (conversation_id, user_id, wrapped_by, wrapped_key, iv, wrapper_pubkey, key_version, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `),
  keyVersionsForUser: db.prepare(`
    SELECT v.key_version AS keyVersion, v.wrapped_key, v.iv, v.wrapped_by AS wrappedBy,
           v.wrapper_pubkey AS owner_public_key
    FROM group_key_versions v
    WHERE v.conversation_id = ? AND v.user_id = ? AND v.key_version > ?
    ORDER BY v.key_version ASC LIMIT 100
  `),
  setKeyVersion: db.prepare(`UPDATE conversations SET current_key_version = ? WHERE id = ?`),
  // الجولة البحثية: علم التدوير المضمون — يرفع عند تغيّر العضوية ويمحوه أول تدوير ناجح
  setKeyRotationPending: db.prepare(`UPDATE conversations SET key_rotation_pending = ? WHERE id = ?`),
  insertAttachment: db.prepare(
    `INSERT INTO attachments (id, conversation_id, uploader_id, size_bytes, created_at) VALUES (?, ?, ?, ?, ?)`
  ),
  getAttachment: db.prepare(`SELECT conversation_id, size_bytes FROM attachments WHERE id = ?`),
  getMessage: db.prepare(`SELECT * FROM messages WHERE id = ?`),
  deleteMessage: db.prepare(`DELETE FROM messages WHERE id = ?`),
  updateMessage: db.prepare(`UPDATE messages SET ciphertext = ?, iv = ?, edited_at = ? WHERE id = ?`),
  deleteGroupKeyForUser: db.prepare(`DELETE FROM group_keys WHERE conversation_id = ? AND user_id = ?`),
  // درس المراجعة 2026-12-16: خروج العضوية يمحو ملفوفاته من الإصدارات أيضًا —
  // تقليل الاحتفاظ: صفوف لموظف لم يعد عضوًا لا تُخدَم أصلًا (نقطة النهاية للعضو حصرًا)
  deleteKeyVersionsForUser: db.prepare(`DELETE FROM group_key_versions WHERE conversation_id = ? AND user_id = ?`),
  insertStory: db.prepare(
    `INSERT INTO stories (user_id, ciphertext, iv, type, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`
  ),
  insertStoryKey: db.prepare(
    `INSERT OR IGNORE INTO story_keys (story_id, user_id, wrapped_key, iv) VALUES (?, ?, ?, ?)`
  ),
  // H-04 الجذري: القصة تُعاد لمن يملك مفتاحها المغلَّف فقط (المؤلف + دائرة المشتركين)
  // — ولا مفتاح لغير صاحبه في أي ناتج
  listStories: db.prepare(`
    SELECT s.id, s.user_id AS userId, u.username, u.public_key AS authorPublicKey,
           s.ciphertext, s.iv, s.type,
           sk.wrapped_key AS wrappedKey, sk.iv AS keyIv,
           s.created_at AS createdAt, s.expires_at AS expiresAt
    FROM stories s
    JOIN users u ON u.id = s.user_id
    JOIN story_keys sk ON sk.story_id = s.id AND sk.user_id = ?
    WHERE s.expires_at > ?
    ORDER BY s.created_at DESC
  `),
  storyViewers: db.prepare(`
    SELECT DISTINCT b.user_id AS uid FROM conversation_members a
    JOIN conversation_members b ON a.conversation_id = b.conversation_id
    WHERE a.user_id = ?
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
  // حذف الاشتراك لمالكه فقط — يمنع حذف اشتراك دفع مستخدم آخر
  deleteDeviceTokenForUser: db.prepare(`DELETE FROM device_tokens WHERE token = ? AND user_id = ?`),
  userTokens: db.prepare(`SELECT token FROM device_tokens WHERE user_id = ?`),
  bumpTokenVersion: db.prepare(`UPDATE users SET token_version = token_version + 1 WHERE id = ?`),
  /* ---------------- الجلسات (P0-2) ---------------- */
  insertSession: db.prepare(
    `INSERT INTO sessions (id, user_id, created_at, last_seen_at, user_agent, ip, device_id) VALUES (?, ?, ?, ?, ?, ?, ?)`
  ),
  getSession: db.prepare(`SELECT * FROM sessions WHERE id = ?`),
  touchSession: db.prepare(`UPDATE sessions SET last_seen_at = ? WHERE id = ?`),
  revokeSession: db.prepare(`UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL`),
  listSessions: db.prepare(
    `SELECT s.id, s.created_at, s.last_seen_at, s.user_agent, s.ip, s.revoked_at,
            d.name AS device_name, d.platform AS device_platform
     FROM sessions s LEFT JOIN devices d ON d.id = s.device_id AND d.user_id = s.user_id
     WHERE s.user_id = ? AND s.revoked_at IS NULL ORDER BY s.created_at DESC LIMIT 50`
  ),
  deleteSessionsForUser: db.prepare(`DELETE FROM sessions WHERE user_id = ?`),
  revokeSessionById: db.prepare(`UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`),
  /* ---------------- رموز التحديث (YJ-11 / ADR-008) ---------------- */
  // الرمز الخام لا يُخزن — id = SHA-256(raw). used_at يميّز المدوَّر فأي عودة له
  // بعد سماحية السباق = إساءة. markRefreshUsed ذري (used_at IS NULL) فسباقُ
  // تبويبين يفوز فيه أحدهما بالدوران والآخر يدخل سماحية السباق بلا تدمير متبادل.
  insertRefreshToken: db.prepare(
    `INSERT INTO refresh_tokens (id, user_id, family_id, session_id, tv, device_id, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ),
  getRefreshToken: db.prepare(`SELECT * FROM refresh_tokens WHERE id = ?`),
  markRefreshUsed: db.prepare(`UPDATE refresh_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL`),
  revokeRefreshFamily: db.prepare(`UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND user_id = ? AND revoked_at IS NULL`),
  deleteRefreshTokensForUser: db.prepare(`DELETE FROM refresh_tokens WHERE user_id = ?`),
  deleteRefreshTokensForDevice: db.prepare(`DELETE FROM refresh_tokens WHERE user_id = ? AND device_id = ?`),
  deleteRefreshTokensForSession: db.prepare(`DELETE FROM refresh_tokens WHERE session_id = ?`),
  sweepRefreshTokens: db.prepare(`DELETE FROM refresh_tokens WHERE expires_at < ?`),
  /* ---------------- 2FA / TOTP (P0-2) ---------------- */
  setTotpSecret: db.prepare(`UPDATE users SET totp_secret = ? WHERE id = ?`),
  enableTotp: db.prepare(`UPDATE users SET totp_enabled = 1 WHERE id = ?`),
  disableTotp: db.prepare(`UPDATE users SET totp_enabled = 0, totp_secret = NULL WHERE id = ?`),
  insertRecoveryCode: db.prepare(`INSERT OR IGNORE INTO totp_recovery (user_id, code_hash) VALUES (?, ?)`),
  getRecoveryCode: db.prepare(`SELECT * FROM totp_recovery WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`),
  useRecoveryCode: db.prepare(`UPDATE totp_recovery SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`),
  clearRecoveryCodes: db.prepare(`DELETE FROM totp_recovery WHERE user_id = ?`),
  /* ---------------- الأجهزة (WS-3.2) ---------------- */
  insertDevice: db.prepare(
    `INSERT OR IGNORE INTO devices (id, user_id, name, platform, device_public_key, created_at, last_seen_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ),
  // لا تُبعث جهازًا مُبطلاً — الشرط revoked_at IS NULL يمنع الإحياء الصامت
  // COALESCE: جهاز بلا مفتاح عام (إصدار أقدم) لا يفقد ما لديه إلا عند وصول مفتاح صالح
  // M3.3: نشر مفتاح PQ للجهاز — بلا إحياء جهاز مُبطلاً ولا عبر مستخدم آخر
  setDevicePqKey: db.prepare(`UPDATE devices SET device_pq_key = ?, last_seen_at = COALESCE(last_seen_at, ?) WHERE id = ? AND user_id = ? AND revoked_at IS NULL`),
  touchDevice: db.prepare(
    `UPDATE devices SET name = ?, platform = ?, device_public_key = COALESCE(?, device_public_key), last_seen_at = ?
     WHERE id = ? AND user_id = ? AND revoked_at IS NULL`
  ),
  getDeviceForUser: db.prepare(`SELECT * FROM devices WHERE id = ? AND user_id = ?`),
  listDevices: db.prepare(
    `SELECT id, name, platform, device_public_key, device_pq_key, created_at, last_seen_at FROM devices
     WHERE user_id = ? AND revoked_at IS NULL ORDER BY last_seen_at DESC LIMIT 50`
  ),
  countActiveDevices: db.prepare(`SELECT COUNT(*) AS c FROM devices WHERE user_id = ? AND revoked_at IS NULL`),
  oldestActiveDeviceId: db.prepare(
    `SELECT id FROM devices WHERE user_id = ? AND revoked_at IS NULL ORDER BY last_seen_at ASC LIMIT 1`
  ),
  revokeDevice: db.prepare(
    `UPDATE devices SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL`
  ),
  deleteSessionsForDevice: db.prepare(`DELETE FROM sessions WHERE user_id = ? AND device_id = ?`),
  /* ---------------- نقل المفاتيح بين الأجهزة (WS-3.2b) ---------------- */
  upsertDeviceKeyWrap: db.prepare(
    `INSERT INTO device_key_wraps (device_id, user_id, payload, from_device_id, updated_at)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(device_id, user_id) DO UPDATE SET
       payload = excluded.payload, from_device_id = excluded.from_device_id, updated_at = excluded.updated_at`
  ),
  getDeviceKeyWrap: db.prepare(
    `SELECT payload, from_device_id, updated_at FROM device_key_wraps WHERE device_id = ? AND user_id = ?`
  ),
  deleteDeviceKeyWrap: db.prepare(`DELETE FROM device_key_wraps WHERE device_id = ? AND user_id = ?`),
  // دوران هوية الحساب يجعل كل التغليفات القديمة ميتة (تغلّف مفتاحًا ملغى) — تُحذف
  deleteDeviceKeyWrapsForUser: db.prepare(`DELETE FROM device_key_wraps WHERE user_id = ?`),
  /* ---------------- X3DH prekeys (ADR-006) ---------------- */
  getSigningPubkey: db.prepare(`SELECT signing_pubkey FROM users WHERE id = ?`),
  setSigningPubkey: db.prepare(`UPDATE users SET signing_pubkey = ? WHERE id = ? AND signing_pubkey IS NULL`),
  findUserByPublicKey: db.prepare(`SELECT id, username FROM users WHERE public_key = ?`),
  insertPrekey: db.prepare(`INSERT OR IGNORE INTO prekeys (user_id, kid, kind, spki, sig, created_at) VALUES (?, ?, ?, ?, ?, ?)`),
  retireOtherSpks: db.prepare(`UPDATE prekeys SET retired_at = ? WHERE user_id = ? AND kind = 'spk' AND kid != ? AND retired_at IS NULL`),
  pruneRetiredSpks: db.prepare(`DELETE FROM prekeys WHERE user_id = ? AND kind = 'spk' AND retired_at IS NOT NULL AND retired_at < ?`),
  // CR-004 (W5.2): created_at يعود مع النشطة ليعرف العميل موعد التدوير (90 يومًا)
  currentSpk: db.prepare(`SELECT kid, spki, sig, created_at FROM prekeys WHERE user_id = ? AND kind = 'spk' AND retired_at IS NULL ORDER BY created_at DESC LIMIT 1`),
  countUnusedOpks: db.prepare(`SELECT COUNT(*) AS c FROM prekeys WHERE user_id = ? AND kind = 'opk' AND used_at IS NULL`),
  pickUnusedOpk: db.prepare(`SELECT id, kid, spki FROM prekeys WHERE user_id = ? AND kind = 'opk' AND used_at IS NULL ORDER BY created_at ASC LIMIT 1`),
  markOpkUsed: db.prepare(`UPDATE prekeys SET used_at = ? WHERE id = ? AND used_at IS NULL`),
  pruneOldUsedOpks: db.prepare(`DELETE FROM prekeys WHERE id IN (SELECT id FROM prekeys WHERE user_id = ? AND kind = 'opk' AND used_at IS NOT NULL ORDER BY used_at ASC LIMIT ?)`),
  upsertPrekeyWrap: db.prepare(`
    INSERT INTO prekey_wraps (user_id, device_id, pid, payload, iv, sender_pk, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(user_id, device_id, pid) DO UPDATE SET
      payload = excluded.payload, iv = excluded.iv, sender_pk = excluded.sender_pk, created_at = excluded.created_at
  `),
  getPrekeyWrap: db.prepare(`SELECT payload, iv, sender_pk FROM prekey_wraps WHERE user_id = ? AND device_id = ? AND pid = ?`),
  deletePrekeyWrapsForUser: db.prepare(`DELETE FROM prekey_wraps WHERE user_id = ? AND device_id = ?`),
  /* ---------------- حذف الحساب (PDPL — إخفاء هوية + تفريغ الحساب) ----------------
     رسائل المرسل تُبقى (sender_id RESTRICT بالتصميم WS-X) لكن صف المرسل يُحيَّر:
     بلا اسم أو بريد أو مفتاح أو كلمة مرور قابلة للربط، وكل الجلسات والأجهزة
     والمفاتيح والنسخ والقصص ورموز التوجيه تُمحى حصرًا لهذا المستخدم. */
  anonymizeUser: db.prepare(`
    UPDATE users SET
      username = ?, email = NULL, google_sub = NULL, google_email = NULL,
      public_key = NULL, signing_pubkey = NULL, password_hash = ?, address = NULL,
      totp_secret = NULL, totp_enabled = 0,
      token_version = token_version + 1
    WHERE id = ?`
  ),
  /* KWAEN-4 (2026-12-20): بقايا حذف الحساب — أحداث الأجهزة ورموز 2FA ومفاتيح قصص الآخرين
     كانت تنجو من المعاملة (DB-001/DB-002 في سجل العيوب). حذف صريح داخل المعاملة نفسها. */
  deleteDeviceEventsForUser: db.prepare(`DELETE FROM device_events WHERE user_id = ?`),
  deleteTotpRecoveryForUser: db.prepare(`DELETE FROM totp_recovery WHERE user_id = ?`),
  deleteStoryKeysForUser: db.prepare(`DELETE FROM story_keys WHERE user_id = ?`),
  /* DB-003: رفع علم التدوير على المحادثات الجماعية التي كان عضوًا فيها — قبل محو عضوياته
     (العضو المحذوف كان يملك مفتاح المجموعة الحالي ملفوفًا له خارج النظام بعد الحذف). */
  markRotationPendingForUserConvs: db.prepare(`
    UPDATE conversations SET key_rotation_pending = 1
    WHERE id IN (SELECT conversation_id FROM conversation_members WHERE user_id = ?)
      AND type IN ('group', 'channel')`
  ),
  /* DB-004/BK-001: المحادثات اليتيمة بعد حذف آخر عضو فيها — رسائلها ومرفقاتها وملفاتها
     كانت تبقى إلى الأبد بلا أي كنس. التنظيف داخل معاملة الحذف + فك الملفات بعد الالتزام. */
  listOrphanConversationIds: db.prepare(`
    SELECT id FROM conversations c
    WHERE NOT EXISTS (SELECT 1 FROM conversation_members cm WHERE cm.conversation_id = c.id)`
  ),
  listConversationAttachmentIds: db.prepare(`SELECT id FROM attachments WHERE conversation_id = ?`),
  deleteConversationChildren: db.prepare(`DELETE FROM room_links WHERE conversation_id = ?`),
  deleteConversationJoinRequests: db.prepare(`DELETE FROM room_join_requests WHERE conversation_id = ?`),
  deleteConversationRoutingTokens: db.prepare(`DELETE FROM routing_tokens WHERE conversation_id = ?`),
  deleteConversationGroupKeys: db.prepare(`DELETE FROM group_keys WHERE conversation_id = ?`),
  deleteConversationGroupKeyVersions: db.prepare(`DELETE FROM group_key_versions WHERE conversation_id = ?`),
  deleteConversationMessages: db.prepare(`DELETE FROM messages WHERE conversation_id = ?`),
  deleteConversationAttachments: db.prepare(`DELETE FROM attachments WHERE conversation_id = ?`),
  deleteConversationRow: db.prepare(`DELETE FROM conversations WHERE id = ?`),
  /* DB-011: كنس احتفاظ الجلسات المُبطلة — ip/user_agent كانت تبقى صفوفًا دائمة بلا سقف. */
  deleteRevokedSessionsBefore: db.prepare(`DELETE FROM sessions WHERE revoked_at IS NOT NULL AND revoked_at < ?`),
  deleteDevicesForUser: db.prepare(`DELETE FROM devices WHERE user_id = ?`),
  deleteDeviceTokensForUser: db.prepare(`DELETE FROM device_tokens WHERE user_id = ?`),
  deletePrekeysForUser: db.prepare(`DELETE FROM prekeys WHERE user_id = ?`),
  deleteAllPrekeyWrapsForUser: db.prepare(`DELETE FROM prekey_wraps WHERE user_id = ?`),
  deleteCloudBackupsForUser: db.prepare(`DELETE FROM cloud_backups WHERE user_id = ?`),
  deleteStoriesForUser: db.prepare(`DELETE FROM stories WHERE user_id = ?`),
  deleteRoutingTokensForUser: db.prepare(`DELETE FROM routing_tokens WHERE user_id = ?`),
  deleteMembershipsForUser: db.prepare(`DELETE FROM conversation_members WHERE user_id = ?`),
  deleteGroupKeysForUser: db.prepare(`DELETE FROM group_keys WHERE user_id = ?`),
  deleteGroupKeyVersionsForUser: db.prepare(`DELETE FROM group_key_versions WHERE user_id = ?`),
  deleteRoomLinksForUser: db.prepare(`DELETE FROM room_links WHERE owner_id = ?`),
  deleteRoomJoinRequestsForUser: db.prepare(`DELETE FROM room_join_requests WHERE user_id = ?`),
  /* ---------------- أحداث الأجهزة (F5-ت24) ---------------- */
  insertDeviceEvent: db.prepare(
    `INSERT INTO device_events (user_id, device_id, event, at) VALUES (?, ?, ?, ?)`
  ),
  listDeviceEvents: db.prepare(
    `SELECT e.id, e.device_id, e.event, e.at, d.name AS device_name
     FROM device_events e LEFT JOIN devices d ON d.id = e.device_id AND d.user_id = e.user_id
     WHERE e.user_id = ? ORDER BY e.at DESC, e.id DESC LIMIT 100`
  ),
  touchDeviceSeen: db.prepare(
    `UPDATE devices SET last_seen_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL`
  ),
  /* ---------------- الغرف الدائمة (F5-ت19) ---------------- */
  insertRoomLink: db.prepare(
    `INSERT INTO room_links (conversation_id, token, owner_id, created_at) VALUES (?, ?, ?, ?)`
  ),
  getRoomLinkByConv: db.prepare(
    `SELECT conversation_id, token, owner_id, created_at, rotated_at FROM room_links
     WHERE conversation_id = ? AND revoked_at IS NULL`
  ),
  getRoomLinkByToken: db.prepare(
    `SELECT conversation_id, owner_id FROM room_links WHERE token = ? AND revoked_at IS NULL`
  ),
  rotateRoomLink: db.prepare(
    `UPDATE room_links SET token = ?, rotated_at = ? WHERE conversation_id = ? AND revoked_at IS NULL`
  ),
  insertJoinRequest: db.prepare(
    `INSERT INTO room_join_requests (conversation_id, user_id, status, created_at)
     VALUES (?, ?, 'pending', ?)
     ON CONFLICT(conversation_id, user_id) DO UPDATE SET
       status = 'pending', created_at = excluded.created_at, decided_at = NULL
     WHERE room_join_requests.status != 'pending'`
  ),
  getJoinRequest: db.prepare(`SELECT * FROM room_join_requests WHERE id = ? AND conversation_id = ?`),
  pendingJoinRequests: db.prepare(
    `SELECT r.id, r.user_id, r.created_at, u.username
     FROM room_join_requests r JOIN users u ON u.id = r.user_id
     WHERE r.conversation_id = ? AND r.status = 'pending' ORDER BY r.created_at ASC LIMIT 100`
  ),
  countPendingJoinRequests: db.prepare(
    `SELECT COUNT(*) AS c FROM room_join_requests WHERE conversation_id = ? AND status = 'pending'`
  ),
  getJoinRequestForUser: db.prepare(
    `SELECT id, status, created_at FROM room_join_requests WHERE conversation_id = ? AND user_id = ?`
  ),
  setJoinRequestStatus: db.prepare(
    `UPDATE room_join_requests SET status = ?, decided_at = ? WHERE id = ?`
  ),
};

// ===== تغليف شفاف للأعمدة الحساسة (تقنية 1) =====
// كل قراءة/كتابة للأعمدة المشفرة تمر من هنا: الكتابة تُشفّر، القراءة تُفك،
// والقيم النصية القديمة (بلا بادئة enc1:) تُعاد كما هي — توافق كامل خلفي.
// الأعمدة المشفرة: messages.ciphertext/iv، stories.ciphertext/iv،
// story_keys.wrapped_key/iv، key_backups.ciphertext/iv،
// group_keys.wrapped_key/iv، users.password_hash
// W3: توافق خلفي — convList كان يقبل 5 معاملات متطابقة (userId)؛ المعدّل الجديد
// يحتاج واحدًا فقط، والمواضع الثلاثة في server.js تبقى كما هي بلا تعديل
stmts.convList = { all: (uid) => stmts.convListV2.all(uid) };

function encRow(row, fields, ctx) {
  if (!row || !atRest.enabled) return row;
  // W3: ctx = «جدول[:مفتاح صف]» — dec يربط enc4 بالـAAD «yijeeb-col:ctx:field»،
  // فلا تُفك قيمة خارج عمودها/جدولها/مستخدمها (نقل صامت مستحيل)
  for (const f of fields) row[f] = atRest.dec(row[f], ctx ? ctx + ":" + f : undefined);
  return row;
}
function encRows(rows, fields, ctx) {
  if (!atRest.enabled) return rows;
  for (const r of rows) encRow(r, fields, ctx);
  return rows;
}

const _insertMessage = stmts.insertMessage;
stmts.insertMessage = {
  run: (cid, uid, type, ct, iv, ...rest) => _insertMessage.run(cid, uid, type, atRest.enc(ct, "messages:ciphertext"), atRest.enc(iv, "messages:iv"), ...rest),
};
const _updateMessage = stmts.updateMessage;
stmts.updateMessage = { run: (ct, iv, ...rest) => _updateMessage.run(atRest.enc(ct, "messages:ciphertext"), atRest.enc(iv, "messages:iv"), ...rest) };
const _getMessage = stmts.getMessage;
stmts.getMessage = { get: (id) => encRow(_getMessage.get(id), ["ciphertext", "iv"], "messages") };
const _insertUser = stmts.insertUser;
// enc4: الإدراج بسياق مؤقت ثم إعادة تشفير بالمعرف الفعلي — ارتباط «users:<id>» كامل
const _reencryptUserHash = db.prepare(`UPDATE users SET password_hash = ? WHERE id = ?`);
stmts.insertUser = {
  run: (u, hash, ...rest) => {
    const r = _insertUser.run(u, atRest.enc(hash, "users:pending:password_hash"), ...rest);
    const id = Number(r.lastInsertRowid);
    _reencryptUserHash.run(atRest.enc(hash, `users:${id}:password_hash`), id);
    return r;
  },
};
const _updatePassword = stmts.updatePassword;
stmts.updatePassword = { run: (hash, id) => _updatePassword.run(atRest.enc(hash, `users:${id}:password_hash`), id) };
const _findUserByUsername = stmts.findUserByUsername;
stmts.findUserByUsername = { get: (u) => { const row = _findUserByUsername.get(u); return encRow(row, ["password_hash", "totp_secret"], row ? `users:${row.id}` : undefined); } };
const _findTotpById = stmts.findTotpById;
stmts.findTotpById = { get: (id) => encRow(_findTotpById.get(id), ["password_hash", "totp_secret"], id ? `users:${id}` : undefined) };
// P0 (مراجعة 2026-12-20): استعلاما حذف الحساب يقرآن password_hash — بلا الغلاف يستلم
// bcrypt.compare نص "enc1:..." فيفشل DELETE /api/account دائمًا عند تفعيل YIJEEB_DB_PASSWORD،
// وanonymizeUser كان يكتب تجزئة صريحة في عمود مشفر. لم يظهر الفشل في الاختبارات لأنها
// تعمل بوضع passthrough — الاختبار الجديد يجري بالوضع المشفر فعليًا.
const _findUserCredentialsById = stmts.findUserCredentialsById;
stmts.findUserCredentialsById = { get: (id) => encRow(_findUserCredentialsById.get(id), ["password_hash"], id ? `users:${id}` : undefined) };
const _anonymizeUser = stmts.anonymizeUser;
stmts.anonymizeUser = { run: (anon, hash, id) => _anonymizeUser.run(anon, atRest.enc(hash, `users:${id}:password_hash`), id) };
const _insertStory = stmts.insertStory;
stmts.insertStory = { run: (uid, ct, iv, ...rest) => _insertStory.run(uid, atRest.enc(ct), atRest.enc(iv), ...rest) };
const _insertStoryKey = stmts.insertStoryKey;
stmts.insertStoryKey = { run: (sid, uid, wk, iv, ...rest) => _insertStoryKey.run(sid, uid, atRest.enc(wk), atRest.enc(iv), ...rest) };
const _listStories = stmts.listStories;
stmts.listStories = { all: (...args) => encRows(_listStories.all(...args), ["ciphertext", "iv", "wrappedKey", "keyIv"]) };
const _upsertKeyBackup = stmts.upsertKeyBackup;
stmts.upsertKeyBackup = { run: (uid, ct, iv, ...rest) => _upsertKeyBackup.run(uid, atRest.enc(ct, `key_backups:${uid}:ciphertext`), atRest.enc(iv, `key_backups:${uid}:iv`), ...rest) };
const _getKeyBackup = stmts.getKeyBackup;
stmts.getKeyBackup = { get: (uid) => encRow(_getKeyBackup.get(uid), ["ciphertext", "iv"], uid ? `key_backups:${uid}` : undefined) };
const _upsertGroupKey = stmts.upsertGroupKey;
stmts.upsertGroupKey = { run: (cid, uid, by, wk, iv, ...rest) => _upsertGroupKey.run(cid, uid, by, atRest.enc(wk, `group_keys:${cid}:${uid}:wrapped_key`), atRest.enc(iv, `group_keys:${cid}:${uid}:iv`), ...rest) };
const _getGroupKey = stmts.getGroupKey;
stmts.getGroupKey = { get: (cid, uid) => encRow(_getGroupKey.get(cid, uid), ["wrapped_key", "iv"], cid != null && uid != null ? `group_keys:${cid}:${uid}` : undefined) };
const _insertKeyVersion = stmts.insertKeyVersion;
// variadic — اللقطة الجديدة (wrapper_pubkey) تمر عبر rest ولا تُسقط بصمت
stmts.insertKeyVersion = { run: (cid, uid, by, wk, iv, ...rest) => _insertKeyVersion.run(cid, uid, by, atRest.enc(wk, `group_key_versions:${cid}:${uid}:wrapped_key`), atRest.enc(iv, `group_key_versions:${cid}:${uid}:iv`), ...rest) };
const _keyVersionsForUser = stmts.keyVersionsForUser;
stmts.keyVersionsForUser = { all: (cid, uid, since) => (_keyVersionsForUser.all(cid, uid, since) || []).map((r) => encRow(r, ["wrapped_key", "iv"], `group_key_versions:${cid}:${uid}`)) };
const _setTotpSecret = stmts.setTotpSecret;
stmts.setTotpSecret = { run: (secret, id) => _setTotpSecret.run(atRest.enc(secret, `users:${id}:totp_secret`), id) };

// ===== التقنية 2: البحث بالعنوان — تطبيع الإدخال قبل البحث =====
const _findUserByAddress = stmts.findUserByAddress;
stmts.findUserByAddress = { get: (a) => { const n = normalizeAddress(a); return n ? _findUserByAddress.get(n) : undefined; } };

// ===== G-1: صفوف المستخدم في مسارات جوجل تحمل أعمدة حساسة تُفك عند القراءة (نفس نمط findUserByUsername) =====
const _findUserByEmail = stmts.findUserByEmail;
stmts.findUserByEmail = { get: (e) => { const row = _findUserByEmail.get(e); return encRow(row, ["password_hash", "totp_secret"], row ? `users:${row.id}` : undefined); } };
const _findUserByGoogleSub = stmts.findUserByGoogleSub;
stmts.findUserByGoogleSub = { get: (s) => { const row = _findUserByGoogleSub.get(s); return encRow(row, ["password_hash", "totp_secret"], row ? `users:${row.id}` : undefined); } };
const _insertGoogleUser = stmts.insertGoogleUser;
const _reencryptGoogleHash = db.prepare(`UPDATE users SET password_hash = ? WHERE id = ?`);
stmts.insertGoogleUser = {
  run: (u, email, sub, gemail, hash, ...rest) => {
    const r = _insertGoogleUser.run(u, email, sub, gemail, atRest.enc(hash, "users:pending:password_hash"), ...rest);
    const id = Number(r.lastInsertRowid);
    _reencryptGoogleHash.run(atRest.enc(hash, `users:${id}:password_hash`), id);
    return r;
  },
};

// ===== واجهات عامة =====
// F4-ت4: رمز توجيه لكل (محادثة، مستخدم) — يُنشأ بكسل عند أول طلب، عشوائي 128 بت
const cryptoNode = require("crypto");
function ensureRoutingToken(conversationId, userId) {
  const row = stmts.getRoutingToken.get(conversationId, userId);
  if (row && row.token) return row.token;
  let token = cryptoNode.randomBytes(16).toString("hex");
  for (let i = 0; i < 5; i++) {
    try { stmts.insertRoutingToken.run(token, conversationId, userId, Date.now()); return token; }
    catch (e) { token = cryptoNode.randomBytes(16).toString("hex"); } // تصادم مفتاح أساسي — إعادة رسم
  }
  throw new Error("routing token generation failed");
}

function saveMessage({ conversationId, userId, type, ciphertext, iv, ephemeralTtl, time, keyVersion, attachmentId, localId }) {
  // P0: انتهاء الزوالية من زمن استلام الخادم لا من الطابع المضبب — بدقيقة تموت خلال دقيقة
  const expiresAt = (ephemeralTtl || 0) > 0 ? Date.now() + (ephemeralTtl || 0) * 1000 : null;
  const info = stmts.insertMessage.run(
    conversationId, userId, type || "text", ciphertext, iv, ephemeralTtl || 0, time, keyVersion || 1, attachmentId || null, localId || null, expiresAt
  );
  return {
    id: info.lastInsertRowid, conversationId, senderId: userId,
    type: type || "text", ciphertext, iv, time,
    ephemeral_ttl: ephemeralTtl || 0, key_version: keyVersion || 1,
    attachmentId: attachmentId || null,
  };
}

function getHistory(conversationId, limit = 100, beforeId = null) {
  // إصلاح H-03: الرسالة الزوالية المنتهية لا تُعاد أبدًا — حتى لو أعيد تشغيل الخادم
  // جلب حد + 1 لمعرفة وجود صفحة أقدم دون طلب إضافي
  const rows = beforeId == null
    ? stmts.history.all(conversationId, Date.now(), limit + 1)
    : stmts.historyBefore.all(conversationId, Number(beforeId), Date.now(), limit + 1);
  const hasMore = rows.length > limit;
  return { messages: encRows(rows.slice(0, limit).reverse(), ["ciphertext", "iv"], "messages"), hasMore };
}

// ت9-ج (نمط TangSengDaoDao المُكيّف): باكفيل تصاعدي — الرسائل الأحدث من مؤشر،
// بنفس مرشح الزوالية ونفس شكل الاستجابة تمامًا ({messages, hasMore}) — صفر
// حقول جديدة في السلك: المؤشر هو معرف الرسالة الخادمي الموجود أصلًا.
function getHistoryAfter(conversationId, limit = 100, afterId = null) {
  if (afterId == null) return { messages: [], hasMore: false };
  // جلب حد + 1 لمعرفة وجود رسائل أحدث دون طلب إضافي — الترتيب تصاعدي فلا عكس
  const rows = stmts.historyAfter.all(conversationId, Number(afterId), Date.now(), limit + 1);
  const hasMore = rows.length > limit;
  return { messages: encRows(rows.slice(0, limit), ["ciphertext", "iv"], "messages"), hasMore };
}

function stats() {
  return {
    totalUsers: stmts.countUsers.get().c,
    totalConversations: stmts.countConvs.get().c,
    totalMessages: stmts.countMsgs.get().c,
    messagesLast24h: stmts.countMsgs24h.get(Date.now() - 86400000).c,
  };
}

// W3: خريطة سياقات enc4 — تُستخدم هنا وفي scripts/migrate-db-encryption.js
// (مصدر واحد يحول دون انحراف الشكل بين الكتابة الحية والترحيل)
function encCtx(table, row) {
  if (table === "messages") return "messages";
  if (table === "users") return row && row.id != null ? `users:${row.id}` : undefined;
  if (table === "key_backups") return row && row.user_id != null ? `key_backups:${row.user_id}` : undefined;
  if (table === "group_keys") return row && row.conversation_id != null && row.user_id != null ? `group_keys:${row.conversation_id}:${row.user_id}` : undefined;
  if (table === "group_key_versions") return row && row.conversation_id != null && row.user_id != null ? `group_key_versions:${row.conversation_id}:${row.user_id}` : undefined;
  return undefined; // stories/story_keys: legacy بلا سياق (توافق خلفي)
}

module.exports = {
  db, dbPath, stmts, atRest, encCtx,
  saveMessage, getHistory, getHistoryAfter, stats, ensureRoutingToken,
  close: () => { try { db.close(); } catch { /* أُغلق سابقًا */ } },
};
