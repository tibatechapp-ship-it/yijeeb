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

const pairHits = new Map();
const requesterHits = new Map();
const targetHits = new Map();

function prune(map, key, windowMs, now) {
  const arr = (map.get(key) || []).filter((t) => now - t < windowMs);
  if (arr.length) map.set(key, arr);
  else map.delete(key);
  return arr;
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
  const pairKey = String(requesterId) + ":" + String(targetId);
  const pair = prune(pairHits, pairKey, PER_PAIR_MS, now);
  const req = prune(requesterHits, String(requesterId), PER_REQUESTER_MS, now);
  const tgt = prune(targetHits, String(targetId), PER_TARGET_MS, now);
  if (pair.length >= PER_PAIR_MAX) return false;
  if (req.length >= PER_REQUESTER_MAX) return false;
  if (tgt.length >= PER_TARGET_MAX) return false;
  pair.push(now); pairHits.set(pairKey, pair);
  req.push(now); requesterHits.set(String(requesterId), req);
  tgt.push(now); targetHits.set(String(targetId), tgt);
  return true;
}

// عقد اختباري — يعيد الحارس لحالة البيت بين الاختبارات (نمط mfa-guard)
function _resetForTests() {
  pairHits.clear();
  requesterHits.clear();
  targetHits.clear();
}

module.exports = { allowOpkIssue, _resetForTests, PER_PAIR_MAX, PER_REQUESTER_MAX, PER_TARGET_MAX };
