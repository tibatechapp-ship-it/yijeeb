"use strict";
/* ============================================================
   KWAEN-4 W4 (YJ4-003 / تصحيح BK-008): حارس إصدار OPK — نوافذ منزلقة.
   السابقة bundleLimiter (120/د لكل IP في security.js) لا تغلق سيناريو
   الاستنزاف المثبت تكامليًا: مهاجم مصادق واحد يجلب bundle ضحية بعشرات
   الطلبات داخل ثوانٍ (24× تحت حد IP) ويستنزف ذخيرتها (سقف 100) فيمنعها
   من تأسيس X3DH جديد حتى الرفع التالي.
   القرار (نمط Signal): تحديد معدل الإصدار لا شرط علاقة — الاتصال الأول
   مع غريب جوهر X3DH. نوافذ ثلاث متوازية:
   - لكل (طالب، هدف): 3/ساعة — الاستهداف المباشر ينفد بسرعة.
   - لكل طالب إجمالًا: 30/ساعة — يمنع المسح الجماعي عبر أهداف كثيرة.
   - لكل هدف إجمالًا: 120/يوم — سقف صرف يومي للضحية مهما تنوع المهاجمون.
   عند بلوغ الحد تُعاد الحزمة بلا OPK (X3DH يعمل بـSPK — opk:null حالة
   قائمة في البروتوكول) ولا يُستهلك مفتاح، والعميل يعلم عبر opk_capped.
   الخادم أحادي النسخة (ADR-010) فالحالة الذاكرية متسقة مع بقية المحددات
   (bundleLimiter/checkSoftRate) — بوابة scale إقلاعية بند مستقل (P1-11).
   ============================================================ */

const PER_PAIR_MS = 60 * 60 * 1000;       // نافذة (طالب، هدف): ساعة
const PER_PAIR_MAX = 3;                   // 3 إصدارات OPK لكل زوج في الساعة
const PER_REQUESTER_MS = 60 * 60 * 1000;  // نافذة الطالب: ساعة
const PER_REQUESTER_MAX = 30;             // 30 إصدارًا إجمالًا للطالب في الساعة
const PER_TARGET_MS = 24 * 60 * 60 * 1000;// نافذة الهدف: يوم
const PER_TARGET_MAX = 120;               // 120 إصدارًا إجماليًا للهدف في اليوم

// R-01 (مراجعة 2026-12-W4): الخرائط الثلاث كانت تنمو بلا تنظيف دوري —
// prune() ينظف مفتاحًا فقط عند لمسه ثانية، فمهاجم يلمس آلاف الأهداف الفريدة
// يضخ الذاكرة على المدى الطويل (المفتاح يُخزن حتى لو لم يُصدر OPK).
// العلاج مزدوج: sweep دوري يمسح المنتهي من الخرائط الثلاث، وسقف مفاتيح
// fail-closed — عند بلوغ السقف بمفاتيح نشطة تُرفض الطلبات الجديدة (SPK
// يبقى متاحًا) بلا إخلاء سجلات الضحايا الموجودين.
const SWEEP_INTERVAL_MS = 10 * 60 * 1000; // تنظيف دوري كل 10 دقائق عند أول طلب
const MAX_MAP_KEYS = 50000;               // سقف أمان لعدد مفاتيح كل خريطة
// W5.1 (مراجعة 2026-12-21): عند الامتلاء بمفاتيح نشطة كان overCap يُجبر مسحًا
// كاملًا في كل طلب — تحويل التكلفة من O(1) إلى O(السقف) لكل مصافحة واستنزاف CPU
// متعمد. التهدئة تُبقي المسح الإجباري فعّالًا (مرة كل 5 ثوان على الأكثر) — الأثر
// الأمني صفر: keys نشطة لا يمسحها sweep أصلًا، وfail-closed يبقى يرفض الجديد
// أثناء التهدئة بلا أي إسقاط لسجلات الضحايا الموجودين.
const OVERCAP_SWEEP_COOLDOWN_MS = 5 * 1000;

const pairHits = new Map();
const requesterHits = new Map();
const targetHits = new Map();
let lastSweepAt = 0;

function prune(map, key, windowMs, now) {
  const arr = (map.get(key) || []).filter((t) => now - t < windowMs);
  if (arr.length) map.set(key, arr);
  else map.delete(key);
  return arr;
}

// يمسح كل المفاتيح التي كامل نوافذها انتهت — لا يترك ذخيرة مفاتيح ميتة
function sweepMap(map, windowMs, now) {
  for (const [key, arr] of map) {
    const fresh = arr.filter((t) => now - t < windowMs);
    if (fresh.length) map.set(key, fresh);
    else map.delete(key);
  }
}

// sweep دوري محسوم بالوقن المحقون (قابل للاختبار حتميًا بلا مؤقتات حية)
// + إجباري عند بلوغ أي خريطة سقفها حتى لو لم تنقضِ الفترة
function maybeSweep(now) {
  const overCap =
    pairHits.size >= MAX_MAP_KEYS ||
    requesterHits.size >= MAX_MAP_KEYS ||
    targetHits.size >= MAX_MAP_KEYS;
  const sinceLast = now - lastSweepAt;
  if (
    lastSweepAt === 0 ||
    now < lastSweepAt ||
    sinceLast >= SWEEP_INTERVAL_MS ||
    // W5.1: المسح الإجباري عند السقف مهدّأ — لا مسح متكرر كل طلب (استنزاف CPU)
    (overCap && sinceLast >= OVERCAP_SWEEP_COOLDOWN_MS)
  ) {
    sweepMap(pairHits, PER_PAIR_MS, now);
    sweepMap(requesterHits, PER_REQUESTER_MS, now);
    sweepMap(targetHits, PER_TARGET_MS, now);
    lastSweepAt = now;
  }
}

// يقرر ما إذا كان إصدار OPK لطلب (requesterId → targetId) مسموحًا الآن.
// عند القبول تُسجَّل الصلة في النوافذ الثلاث؛ عند الرفض لا أثر ولا استهلاك.
function allowOpkIssue(requesterId, targetId, now = Date.now()) {
  if (!Number.isFinite(now) || now <= 0) return false;
  // عقد المدخلات: معرفات مستخدم سليمة فقط — عدد صحيح موجب أو نص غير فارغ محدود.
  // معرف فارغ/غريب لا يدخل النوافذ إطلاقًا فلا يلوث مفاتيح الخرائط ولا يتجاوزها.
  const okId = (v) =>
    (Number.isInteger(v) && v > 0) ||
    (typeof v === "string" && v.length > 0 && v.length <= 128);
  if (!okId(requesterId) || !okId(targetId)) return false;
  maybeSweep(now);
  const reqKey = String(requesterId);
  const tgtKey = String(targetId);
  const pairKey = reqKey + ":" + tgtKey;
  const pair = prune(pairHits, pairKey, PER_PAIR_MS, now);
  const req = prune(requesterHits, reqKey, PER_REQUESTER_MS, now);
  const tgt = prune(targetHits, tgtKey, PER_TARGET_MS, now);
  // سقف fail-closed: مفتاح جديد (غير متتبع) لا يدخل خريطة ممتلئة بمفاتيح نشطة
  // — الرفض هنا آمن بروتوكوليًا (opk:null / SPK متاح) ولا يُسقط سجلات الموجودين
  if (
    (!pairHits.has(pairKey) && pairHits.size >= MAX_MAP_KEYS) ||
    (!requesterHits.has(reqKey) && requesterHits.size >= MAX_MAP_KEYS) ||
    (!targetHits.has(tgtKey) && targetHits.size >= MAX_MAP_KEYS)
  ) {
    return false;
  }
  if (pair.length >= PER_PAIR_MAX) return false;
  if (req.length >= PER_REQUESTER_MAX) return false;
  if (tgt.length >= PER_TARGET_MAX) return false;
  pair.push(now); pairHits.set(pairKey, pair);
  req.push(now); requesterHits.set(reqKey, req);
  tgt.push(now); targetHits.set(tgtKey, tgt);
  return true;
}

// عقد اختباري — يعيد الحارس لحالة البيت بين الاختبارات (نمط mfa-guard)
function _resetForTests() {
  pairHits.clear();
  requesterHits.clear();
  targetHits.clear();
  lastSweepAt = 0;
}

// عقد اختباري — أحجام الخرائط الثلاث لإثبات التنظيف والسقف بالأدلة
function _statsForTests() {
  return { pairs: pairHits.size, requesters: requesterHits.size, targets: targetHits.size };
}

module.exports = {
  allowOpkIssue,
  _resetForTests,
  _statsForTests,
  PER_PAIR_MAX,
  PER_REQUESTER_MAX,
  PER_TARGET_MAX,
  SWEEP_INTERVAL_MS,
  OVERCAP_SWEEP_COOLDOWN_MS,
  MAX_MAP_KEYS,
};
