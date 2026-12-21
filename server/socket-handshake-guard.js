"use strict";
/* ============================================================
   BK-009 (W5.2 — مراجعة 2026-12-21 مُتحقق حيًا على main@2af86e9):
   مصافحات Socket.IO الفاشلة كانت بلا throttle — مهاجم يكرر مصافحات
   برموز مزيفة يجبر الخادم على verifyToken (bcrypt/قاعدة) + findUserById
   + sessionValid في كل محاولة، واستنزاف CPU/SQLite بلا سقف.
   العلاج: نوافذ منزلقة 15 فشل/دقيقة لكل عنوان — الفحص قبل JWT/SQLite
   فحسب، والفشل مسجل قبل رد unauthorized. نمط الحارس نفسه في
   prekey-guard.js: sweep دوري + سقف عناوين (10000) + تهدئة المسح
   الإجباري (درس W6-04 — لا مسح كل طلب عند السقف).
   قراران موثقان:
   1) سقف العناوين fail-open في التتبع حصرًا — عنوان جديد لا يدخل خريطة
      ممتلئة (لا استنزاف ذاكرة)، والحماية تبقى للعناوين المتتبعة؛ الرفض
      هنا للاختزال لا بروتوكوليًا.
   2) العنوان عبر ipFromHandshake: مع TRUST_PROXY>=1 تُوثق آخر حلقة في
      X-Forwarded-For (ما أضافه الوكيل المباشر الموثوق — مقاوم للتزوير
      لأن الوكيل الصادق يستبدل/يلحق)، وإلا عنوان المقابس مباشرة — نفس
      دلالات express trust proxy=1 التي يعمل بها باقي محددات الخادم.
   اختبارات: server/tests/w5-2-handshake-guard.test.js — سلوكية حتمية
   (حقن now) بعقود تفشل على الكود القديم (بلا guard كان كل شيء يُسمح).
   ============================================================ */
const { parseTrustProxy } = require("./trust-proxy");

const IO_FAIL_WINDOW_MS = 60 * 1000;   // نافذة الدقيقة الواحدة
const IO_FAIL_MAX = 15;                // 15 فشل/دقيقة لكل عنوان
const IO_FAIL_MAX_IPS = 10000;         // سقف العناوين المتتبعة
const SWEEP_COOLDOWN_MS = 5 * 1000;    // درس W6-04: المسح عند السقف مهدّأ

const hits = new Map(); // ip -> [أزمنة الفشل]
let lastSweepAt = 0;

function ipFromHandshake(socket, env = process.env) {
  const hs = socket && socket.handshake;
  const { hops } = parseTrustProxy(env.TRUST_PROXY);
  if (hops >= 1 && hs && hs.headers) {
    const xff = String(hs.headers["x-forwarded-for"] || "");
    if (xff) {
      const parts = xff.split(",").map((s) => s.trim()).filter(Boolean);
      if (parts.length) return parts[parts.length - 1];
    }
  }
  return (hs && hs.address) || "unknown";
}

function sweepMap(now) {
  for (const [k, arr] of hits) {
    const fresh = arr.filter((t) => now - t < IO_FAIL_WINDOW_MS);
    if (fresh.length) hits.set(k, fresh);
    else hits.delete(k);
  }
}

function maybeSweep(now) {
  const overCap = hits.size >= IO_FAIL_MAX_IPS;
  const sinceLast = now - lastSweepAt;
  if (
    lastSweepAt === 0 ||
    now < lastSweepAt ||
    sinceLast >= IO_FAIL_WINDOW_MS ||
    (overCap && sinceLast >= SWEEP_COOLDOWN_MS)
  ) {
    sweepMap(now);
    lastSweepAt = now;
  }
}

// هل تُسمح مصافحة هذا العنوان؟ فحص رخيص قبل JWT/SQLite — لا يلمس القاعدة
function checkFail(ip, now = Date.now()) {
  if (typeof ip !== "string" || !ip) return true; // عنوان غريب — لا نعاقب على غيابه
  maybeSweep(now);
  const arr = (hits.get(ip) || []).filter((t) => now - t < IO_FAIL_WINDOW_MS);
  if (arr.length) hits.set(ip, arr);
  else hits.delete(ip);
  return arr.length < IO_FAIL_MAX;
}

// تسجيل فشل مصافحة — سقف العناوين يمنع نمو الذاكرة بلا إسقاط المتتبعين
function recordFail(ip, now = Date.now()) {
  if (typeof ip !== "string" || !ip) return;
  maybeSweep(now);
  const arr = (hits.get(ip) || []).filter((t) => now - t < IO_FAIL_WINDOW_MS);
  if (!arr.length && !hits.has(ip) && hits.size >= IO_FAIL_MAX_IPS) return;
  arr.push(now);
  hits.set(ip, arr);
}

// عقد اختباري — يعيد الحارس لحالة البيت بين الاختبارات
function _resetForTests() {
  hits.clear();
  lastSweepAt = 0;
}

// عقد اختباري — حجم الخريطة لإثبات التنظيف والسقف بالأدلة
function _statsForTests() {
  return { ips: hits.size };
}

module.exports = {
  checkFail,
  recordFail,
  ipFromHandshake,
  _resetForTests,
  _statsForTests,
  IO_FAIL_WINDOW_MS,
  IO_FAIL_MAX,
  IO_FAIL_MAX_IPS,
  SWEEP_COOLDOWN_MS,
};
