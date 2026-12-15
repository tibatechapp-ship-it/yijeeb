"use strict";
/* ============================================================
   حارس محاولات رمز التحقق الثنائي (2FA) — لكل حساب على حدة
   جولة 2026-12 (R2-ث3) وفق OWASP Authentication Cheat Sheet:
   حد معدل IP الوحيد لا يمنع تخمين الرمز الموزع من عناوين متعددة
   (نافذة TOTP ±1 تعني 3 رموز صالحة لكل حقبة 30 ثانية — احتمال
   الإصابة لكل محاولة 3/1000000، والتكرار الموزع يرفعها خطيًا).
   لذلك: 5 محاولات فاشلة → منع الحساب 10 دقائق ثم تصفير.
   ذاكرة داخلية مقصودة (بلا SQL): الحالة تشغيلية عابرة، وضياعها
   عند إعادة التشغيل يعني عودة التبريد للنافذة — لا ضرر أمني.
   وحدة نقية بلا اعتماديات — قابلة للاختبار المباشر بـ node:test.
   ============================================================ */
const MFA_MAX_ATTEMPTS = 5;
const MFA_COOLDOWN_MS = 10 * 60 * 1000;

const fails = new Map(); // userId -> { count, blockedUntil }

function allowed(userId, now = Date.now()) {
  const e = fails.get(userId);
  if (!e) return true;
  if (e.blockedUntil && now < e.blockedUntil) return false;
  return true;
}

function blockedFor(userId, now = Date.now()) {
  const e = fails.get(userId);
  if (!e || !e.blockedUntil || now >= e.blockedUntil) return 0;
  return e.blockedUntil - now;
}

function recordFail(userId, now = Date.now()) {
  const e = fails.get(userId) || { count: 0, blockedUntil: 0 };
  if (e.blockedUntil && now < e.blockedUntil) return false; // محاولة أثناء المنع — لا تطيل الحصار بلا نهاية
  e.count += 1;
  if (e.count >= MFA_MAX_ATTEMPTS) {
    e.count = 0;
    e.blockedUntil = now + MFA_COOLDOWN_MS;
  }
  fails.set(userId, e);
  return true;
}

function reset(userId) { fails.delete(userId); }

// تشخيص/اختبار: تفريغ المدخلات المنتهية (عدّاد صفري وانتهى التبريد)
function clearExpired(now = Date.now()) {
  let dropped = 0;
  for (const [k, e] of fails) {
    if (!e.count && (!e.blockedUntil || now >= e.blockedUntil)) { fails.delete(k); dropped++; }
  }
  return dropped;
}

module.exports = { MFA_MAX_ATTEMPTS, MFA_COOLDOWN_MS, allowed, blockedFor, recordFail, reset, clearExpired };
