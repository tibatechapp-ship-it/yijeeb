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
      // YJ-15 (CodeQL file-system-race): كتابة ذرية بصلاحية 0600 من اللحظة الأولى —
      // كان writeFileSync ثم chmod يترك المفتاح الخاص مقروءًا عالميًا في النافذة بينهما
      const tmpFile = keyFile + ".tmp";
      fs.writeFileSync(tmpFile, JSON.stringify(keys), { encoding: "utf8", mode: 0o600 });
      fs.renameSync(tmpFile, keyFile);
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

// ===== درس التحقق المستقل (2026-12-17): التحقق من وجهة الاشتراك قبل تخزينها/إرسالها =====
// الخادم يرسل POST إلى `subscription.endpoint` الذي يتحكم به المستخدم — بلا تحقق
// كان يمكن توجيه الخادم نحو عناوين داخلية (SSRF: localhost/169.254/شبكات خاصة).
// القاعدة: https حصرًا، بلا بيانات دخول في العنوان، وبلا IP حرفي (v4 خاص/محلي أو
// v6 محلي) ولا أسماء loopback — بوابات الدفع الحقيقية وذاتية الاستضافة دومًا نطاقات
// عامة، فالرفض هنا لا يكسر أي استخدام مشروع. DNS-rebinding متبقٍ موثق (يتطلب
// تثبيت DNS عند الإرسال — خارطة لاحقة).
const PUSH_ENDPOINT_MAX_LEN = 2048;
const PRIVATE_V4 = (a, b) =>
  a === 0 || a === 10 || a === 127 ||
  (a === 169 && b === 254) ||            // link-local (يشمل 169.254.169.254 — بيانات السحابة)
  (a === 172 && b >= 16 && b <= 31) ||
  (a === 192 && b === 168) || a >= 224;  // multicast/reserved
function validatePushEndpoint(raw) {
  if (typeof raw !== "string" || !raw || raw.length > PUSH_ENDPOINT_MAX_LEN) return false;
  let u;
  try { u = new URL(raw); } catch { return false; }
  if (u.protocol !== "https:") return false;
  if (u.username || u.password) return false;
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) return false;
  const v4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const oct = v4.slice(1).map(Number);
    if (oct.some((x) => x > 255)) return false;
    if (PRIVATE_V4(oct[0], oct[1])) return false;
    return true; // IP عام حرفي — مسموح نظريًا لكنه غير موجود عمليًا في بوابات الدفع
  }
  if (host.includes(":")) {
    // IPv6 حرفي — يُرفض إن كان محليًا/خاصًا؛ loopback/link-local/unique-local
    const h = host.replace(/^\[|\]$/g, "");
    if (/^f[cd]/.test(h) || /^(0*|::1)$/.test(h) || /^fe[89ab]/.test(h)) return false;
    return true;
  }
  return host.includes("."); // اسم نطاق مشروع
}

function registerSubscription(userId, subscription) {
  const now = Date.now();
  const json = JSON.stringify(subscription);
  if (json.length > 8000) return false; // حد الحجم — منع تخزين سلاسل ضخمة
  // SSRF: الوجهة يجب أن تكون نطاق دفع مشروع قبل التخزين
  if (!validatePushEndpoint(subscription && subscription.endpoint)) return false;
  stmts.upsertDeviceToken.run(json, userId, "web", now, now);
  return true;
}
function unregisterSubscription(subscription, userId = null) {
  try {
    // إصلاح: حذف الاشتراك مقيد بمالكه — لا حذف اشتراك مستخدم آخر
    if (userId != null) stmts.deleteDeviceTokenForUser.run(JSON.stringify(subscription), String(userId));
    else stmts.deleteDeviceToken.run(JSON.stringify(subscription));
  } catch { /* حذف الاشتراك فاشل لا يمنع البقية */ }
}

async function sendToUser(userId, { title, body, data = {} }) {
  if (!ready) return;
  const rows = stmts.userTokens.all(userId);
  for (const r of rows) {
    let sub;
    try { sub = JSON.parse(r.token); } catch { continue; }
    // دفاع عمق: الوجهة تُعاد مراجعتها عند الإرسال (صف قديم مخزّن قبل التفعيل)
    if (!validatePushEndpoint(sub && sub.endpoint)) {
      try { stmts.deleteDeviceToken.run(r.token); } catch { /* صف شرير فاشل الحذف يتجاوز */ }
      continue;
    }
    try {
      await webpush.sendNotification(sub, JSON.stringify({ title, body, data }));
    } catch (e) {
      if (e.statusCode === 404 || e.statusCode === 410) {
        try { stmts.deleteDeviceToken.run(r.token); } catch { /* توكن ميت فاشل الحذف يتجاوز */ }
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
  init, vapidPublicKey, registerSubscription, unregisterSubscription, sendToUser, queueBatched, _resetBatchState, validatePushEndpoint,
  get ready() { return ready; },
};
