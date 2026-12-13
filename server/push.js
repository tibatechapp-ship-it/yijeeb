// إشعارات Web Push عبر VAPID — بلا وسيط خارجي
// الاشتراكات تُخزَّن في device_tokens (platform = 'web') كسلسلة JSON
const webpush = require("web-push");
const path = require("path");
const fs = require("fs");
const { stmts } = require("./db");

let ready = false;
let VAPID_PUBLIC = null;

function init() {
  const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "..", "data");
  const keyFile = path.join(DATA_DIR, "vapid.json");

  let keys = null;
  if (process.env.WEB_PUSH_PUBLIC_KEY && process.env.WEB_PUSH_PRIVATE_KEY) {
    keys = { publicKey: process.env.WEB_PUSH_PUBLIC_KEY, privateKey: process.env.WEB_PUSH_PRIVATE_KEY };
  } else if (fs.existsSync(keyFile)) {
    try { keys = JSON.parse(fs.readFileSync(keyFile, "utf8")); } catch { keys = null; }
  } else {
    // توليد مرة واحدة وحفظها — نفس المفاتيح تُستخدم في كل الإقلاعات
    try {
      keys = webpush.generateVAPIDKeys();
      fs.writeFileSync(keyFile, JSON.stringify(keys), "utf8");
      // صلاحية الملف: المفتاح الخاص يجب ألا يكون مقروءًا لكل المستخدمين
      try { fs.chmodSync(keyFile, 0o600); } catch { /* بعض الأنظمة */ }
      console.log("[push] generated new VAPID keys →", keyFile);
    } catch (e) {
      console.error("[push] key generation failed:", e.message);
      return;
    }
  }

  try {
    webpush.setVapidDetails(
      process.env.VAPID_SUBJECT || "mailto:chatyijeeb@gmail.com",
      keys.publicKey,
      keys.privateKey
    );
    VAPID_PUBLIC = keys.publicKey;
    ready = true;
    console.log("[push] ready (VAPID)");
  } catch (e) {
    console.error("[push] init failed:", e.message);
  }
}

function vapidPublicKey() { return VAPID_PUBLIC; }

function registerSubscription(userId, subscription) {
  const now = Date.now();
  const json = JSON.stringify(subscription);
  if (json.length > 8000) return false; // حد الحجم — منع تخزين سلاسل ضخمة
  stmts.upsertDeviceToken.run(json, userId, "web", now, now);
  return true;
}
function unregisterSubscription(subscription, userId = null) {
  try {
    // إصلاح: حذف الاشتراك مقيد بمالكه — لا حذف اشتراك مستخدم آخر
    if (userId != null) stmts.deleteDeviceTokenForUser.run(JSON.stringify(subscription), String(userId));
    else stmts.deleteDeviceToken.run(JSON.stringify(subscription));
  } catch {}
}

async function sendToUser(userId, { title, body, data = {} }) {
  if (!ready) return;
  const rows = stmts.userTokens.all(userId);
  for (const r of rows) {
    let sub;
    try { sub = JSON.parse(r.token); } catch { continue; }
    try {
      await webpush.sendNotification(sub, JSON.stringify({ title, body, data }));
    } catch (e) {
      if (e.statusCode === 404 || e.statusCode === 410) {
        try { stmts.deleteDeviceToken.run(r.token); } catch {}
      }
    }
  }
}

// ===== F4-ت25: إشعارات مجمعة =====
// الرسائل المتتابعة خلال نافذة زمنية قصيرة (PUSH_BATCH_MS، افتراضي 3 ثوانٍ) تُجمَع
// في ملخص واحد لكل مستخدم — تقلل الضجيج وتخفض عدد الطلبات لبوابات الدفع، ولا يمس
// التشفير إطلاقًا (الحمولة أصلًا معتمة: عنوان عام بلا محتوى ولا أسماء).
// PUSH_BATCH_MS=0 أو "0" يعطّل التجميع (سلوك فوري كما قبل).
const batchTimers = new Map(); // userId -> { timer, count, payload }
function batchWindowMs() {
  const v = Number(process.env.PUSH_BATCH_MS);
  return Number.isFinite(v) && v > 0 ? v : 3000;
}
function queueBatched(userId, payload, opts = {}) {
  const sendFn = opts.sendFn || sendToUser;
  const setT = opts.setTimeoutFn || ((fn, ms) => { const t = setTimeout(fn, ms); if (t && t.unref) t.unref(); return t; });
  const win = opts.windowMs != null ? opts.windowMs : batchWindowMs();
  if (!win) { // تجميع معطل — فوري
    return Promise.resolve(sendFn(userId, payload));
  }
  const cur = batchTimers.get(userId);
  if (cur) {
    cur.count += 1;
    cur.payload = payload; // آخر حمولة تحمل أحدث بيانات توجيه
    return cur.promise;
  }
  let resolveP;
  const promise = new Promise((res) => { resolveP = res; });
  const entry = { count: 1, payload, promise, timer: null };
  batchTimers.set(userId, entry);
  entry.timer = setT(async () => {
    batchTimers.delete(userId);
    const c = entry.count;
    const p = entry.payload;
    const summary = {
      ...p,
      body: c > 1 ? `${p.body} (${c})` : p.body,
    };
    try {
      await sendFn(userId, summary);
    } catch { /* الدفع اختياري */ }
    resolveP({ batched: c > 1, count: c });
  }, win);
  return promise;
}
function _resetBatchState() { // للاختبارات
  for (const [, e] of batchTimers) { if (e.timer && e.timer.unref) e.timer.unref(); clearTimeout(e.timer); }
  batchTimers.clear();
}

module.exports = {
  init, vapidPublicKey, registerSubscription, unregisterSubscription, sendToUser, queueBatched, _resetBatchState,
  get ready() { return ready; },
};
