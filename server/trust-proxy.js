"use strict";
/* P0-03 — إصلاح فخ TRUST_PROXY (مراجعة الملاحظات، البند 4 / خريطة الطريق المستوى صفر):
   - التحليل: عدد صحيح 0..5، وtrue بمعنى 1 — ما عدا ذلك قيمة شاذة لا تُصمت.
   - قيمة غير صالحة: فشل إقلاع صريح في الإنتاج، وتحذير + عوملة بصفر في التطوير.
   - بلا ضبط في الإنتاج: تحذير واحد (التشغيل المباشر مشروع؛ الخطر هو بروكسي بلا ثقة).
   - ترويسات X-Forwarded-* والثقة صفر: القيم مُهمَلة (express يعتمد عناوين المقابس)،
     وتُحذَّر مرة واحدة ويُرفع عداد xff_untrusted في /metrics للملاحظة دون تلوث سجلات كل طلب.
   الاختبارات: server/tests/trust-proxy.test.js — وحدة + HTTP حقيقي + فشل إقلاع. */
const metrics = require("./metrics");

const XFF_HEADERS = ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"];

function parseTrustProxy(raw) {
  if (raw === undefined || raw === null || raw === "") return { hops: 0, unset: true };
  if (raw === "true") return { hops: 1 };
  if (/^[0-5]$/.test(raw)) return { hops: parseInt(raw, 10) };
  return { hops: null, invalid: raw };
}

function applyTrustProxy(app, { env = process.env, logger = console } = {}) {
  const isProd = env.NODE_ENV === "production";
  const { hops, unset, invalid } = parseTrustProxy(env.TRUST_PROXY);
  if (invalid !== undefined) {
    if (isProd) {
      throw new Error(`TRUST_PROXY="${invalid}" قيمة غير صالحة — المسموح: عدد صحيح 0 إلى 5 أو true (بمعنى 1). أصلحها ثم أعد الإقلاع.`);
    }
    logger.warn(`[SECURITY-WARN] TRUST_PROXY="${invalid}" غير صالحة (المسموح 0..5 أو true) — عُوملت كصفر. في الإنتاج كانت ستفشل صراحةً.`);
  }
  if (isProd && unset) {
    logger.warn("[SECURITY-WARN] TRUST_PROXY غير مضبوط في الإنتاج. خلف بروكسي (Render/nginx) اضبط TRUST_PROXY=1 وإلا أصبحت عدادات حد المعدل عالمية؛ تشغيل مباشر بلا بروكسي فلا مشكلة.");
  }
  const effective = hops === null ? 0 : hops; // الشاذ في التطوير: عوملة صفر فعليًا
  app.set("trust proxy", effective);
  let warnedOnce = false;
  app.use((req, res, next) => {
    if (effective === 0 && XFF_HEADERS.some((h) => req.headers[h] !== undefined)) {
      metrics.inc("xff_untrusted");
      if (!warnedOnce) {
        warnedOnce = true;
        logger.warn("[SECURITY-WARN] وصلت ترويسات X-Forwarded-* والثقة بصفر — القيم مُهمَلة ويُعتمد عنوان المقبس مباشرة (خلف بروكسي اضبط TRUST_PROXY بعدد القفزات).");
      }
    }
    next();
  });
  return effective;
}

module.exports = { parseTrustProxy, applyTrustProxy };
