"use strict";
/* ============================================================
   ADR-010 ت1+ت2 — التوسع الأفقي الاختياري عبر REDIS_URL
   ============================================================
   غياب REDIS_URL يحفظ سلوك النسخة الواحدة حرفيًا كما هو: بلا محول،
   وحدود المعدل بذاكرتها الافتراضية — لا عميل يُنشأ ولا اتصال يُحاول.
   حضوره يعني: الحضور والغرف والعدّادات تُشارك عبر Redis (ت1+ت2).
   فشل Redis بعد التفعيل فشل مغلق مقصود (fail-closed): إجابات الحاجب
   ترفض بدل أن تُمرَّر بلا عدّ — تجاوز حدود المعدل أخطر من انقطاع قصير.
   العمليات المرجعية: بوابة ت1 = محادثة حية بين عميلين على نسختين
   (tests/scaling-redis.test.js — خط CI مستقل بخدمة redis)، وبوابة ت2 =
   عدّادات موحّدة تنجو من إعادة النشر (الاختبار ذاته).
   ============================================================ */

let pubClient = null;
let subClient = null;
let limiterClient = null;
let adapterAttached = false;

function redisUrl() {
  return process.env.REDIS_URL || "";
}

/* استراتيجية إعادة اتصال محدودة — الافتراضي في node-redis يعيد المحاولة إلى ما لا نهاية،
   ما يجعل فشل الإقلاع (redis غير موجود) يعلّق بدل رفض صريح. بعد ~20 محاولة تستسلم
   فترفض attachAdapter ويسجل الخادم ويتابع بلا محول، ومخزن الحاجب يفشل مغلقًا. */
const REDIS_RECONNECT_STRATEGY = (retries) =>
  (retries >= 20 ? new Error("redis: تجاوز محاولات إعادة الاتصال") : Math.min(retries * 200, 2000));

const REDIS_SOCKET_OPTS = { socket: { reconnectStrategy: REDIS_RECONNECT_STRATEGY } };

function scalingEnabled() {
  return !!redisUrl();
}

/* ت1: إرفاق محول Socket.IO عبر Redis — يُستدعى مرة عند الإقلاع قبل أي اتصال.
   يعيد دالة إغلاق، أو null إن كانت الميزة معطلة. */
async function attachAdapter(io, log = console) {
  const url = redisUrl();
  if (!url) {
    log.log("[scaling] REDIS_URL غير مضبوط — سلوك النسخة الواحدة محفوظ (ت1/ت2 معطلان)");
    return null;
  }
  if (adapterAttached) return null;
  const { createClient } = require("redis");
  const { createAdapter } = require("@socket.io/redis-adapter");
  pubClient = createClient({ url, ...REDIS_SOCKET_OPTS });
  subClient = pubClient.duplicate();
  pubClient.on("error", (e) => log.error("[scaling] redis pub:", (e && e.message) || e));
  subClient.on("error", (e) => log.error("[scaling] redis sub:", (e && e.message) || e));
  await Promise.all([pubClient.connect(), subClient.connect()]);
  io.adapter(createAdapter(pubClient, subClient));
  adapterAttached = true;
  log.log("[scaling] محول Socket.IO عبر Redis مُرفق (ت1) — الحضور والغرف صارت مشتركة عبر النسخ");
  return async () => shutdown();
}

/* ت2: مخزن مشترك لحدود المعدل — عميل واحد مشترك لكل العملية، وبادئة لكل حاجب
   لمنع تضارب المفاتيح. بلا REDIS_URL يعيد undefined فتبقى الذاكرة الافتراضية
   (سلوك اليوم حرفيًا). العميل يتصل بخلفية؛ الأوامر تصطف حتى الجاهزية. */
function makeLimiterStore(prefix, log = console) {
  const url = redisUrl();
  if (!url) return undefined;
  if (!limiterClient) {
    const { createClient } = require("redis");
    limiterClient = createClient({ url, ...REDIS_SOCKET_OPTS });
    limiterClient.on("error", (e) => log.error("[scaling] redis limiter:", (e && e.message) || e));
    limiterClient.connect().catch((e) => log.error("[scaling] redis connect:", (e && e.message) || e));
  }
  const { RedisStore } = require("rate-limit-redis");
  return new RedisStore({
    prefix: `yijeeb:rl:${prefix}:`,
    // rate-limit-redis يستدعي sendCommand بوسائط متفاطعة (نمط callback/ioredis)،
    // بينما node-redis v4 يتوقع مصفوفة واحدة — كان الانتشار ...args يفتّت الأمر
    // أحرفًا (ERR unknown command 'S' args 'C' 'R' 'I' 'P' 'T') فينهار الحاجب 500.
    sendCommand: (...args) => limiterClient.sendCommand(args),
  });
}

/* إغلاق رشيق ضمن gracefulShutdown — فشله لا يمنع الخروج */
function shutdown() {
  const jobs = [];
  if (pubClient) { jobs.push(pubClient.quit().catch(() => {})); pubClient = null; }
  if (subClient) { jobs.push(subClient.quit().catch(() => {})); subClient = null; }
  if (limiterClient) { jobs.push(limiterClient.quit().catch(() => {})); limiterClient = null; }
  adapterAttached = false;
  return Promise.allSettled(jobs);
}

module.exports = { attachAdapter, makeLimiterStore, scalingEnabled, shutdown };
