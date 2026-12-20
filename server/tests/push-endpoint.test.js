"use strict";
/* ============================================================
   اختبارات التحقق المستقل: وجهة اشتراك الدفع (SSRF)
   — الخادم يرسل POST إلى endpoint يتحكم به المستخدم؛ فلا يُقبل
   إلا https لنطاق عام: لا localhost/لا IP خاص/لا link-local/لا
   بيانات دخول في العنوان. + رفض تسجيل الوجهة الشريرة 400.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");

const os = require("node:os");
const fs = require("node:fs");
const path = require("node:path");
// P0 (مراجعة 2026-12-20): عزل بيانات الاختبار — push.js يحمل db.js بـDATA_DIR
// الافتراضي فكان التشغيل المتعاقب بالوضعين (عادي ثم مشفر) يلوث server/data
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-push-unit-"));
const push = require("../push.js");
const validate = push.validatePushEndpoint;

test("نطاقات دفع مشروع تُقبل", () => {
  assert.equal(validate("https://fcm.googleapis.com/fcm/send/abc123"), true);
  assert.equal(validate("https://updates.push.services.mozilla.com/wpush/v2/gcm/xyz"), true);
  assert.equal(validate("https://webpush.apple.com/path"), true);
  assert.equal(validate("https://ntfy.example.org/mytopic"), true); // ذاتية الاستضافة بنطاق عام
  assert.equal(validate("https://wns.notify.windows.com/?token=abc"), true);
});

test("وجهات SSRF الشائعة تُرفض", () => {
  assert.equal(validate("http://169.254.169.254/latest/meta-data/"), false, "http + بيانات السحابة");
  assert.equal(validate("https://169.254.169.254/latest/meta-data/"), false, "link-local حتى مع https");
  assert.equal(validate("https://127.0.0.1:3000/health"), false, "loopback");
  assert.equal(validate("https://10.0.0.5/internal"), false, "شبكة خاصة");
  assert.equal(validate("https://192.168.1.10/admin"), false, "شبكة خاصة");
  assert.equal(validate("https://172.16.0.9/x"), false, "شبكة خاصة");
  assert.equal(validate("https://localhost/x"), false, "localhost");
  assert.equal(validate("https://app.localhost/x"), false, "قفزة DNS محلية");
  assert.equal(validate("https://metadata.internal/x"), false, "نطاق داخلي");
  assert.equal(validate("https://box.local/x"), false, "mDNS");
  assert.equal(validate("https://[::1]/x"), false, "IPv6 loopback");
  assert.equal(validate("https://[fd00::1]/x"), false, "IPv6 unique-local");
  assert.equal(validate("https://[fe80::1]/x"), false, "IPv6 link-local");
});

test("أشكال تالفة تُرفض", () => {
  assert.equal(validate(""), false);
  assert.equal(validate(null), false);
  assert.equal(validate(undefined), false);
  assert.equal(validate(42), false);
  assert.equal(validate("not-a-url"), false);
  assert.equal(validate("ftp://fcm.googleapis.com/x"), false, "بروتوكول غير https");
  assert.equal(validate("https://user:pass@fcm.googleapis.com/x"), false, "بيانات دخول في العنوان");
  assert.equal(validate("https://" + "a".repeat(2100) + ".com/x"), false, "طول مفرط");
  assert.equal(validate("https://nodot"), false, "اسم بلا نطاق");
});

test("IP عام حرفي يمر (نادرًا مشروع) — والعام فوق نطاق الحجز لا يُخلط بالخاص", () => {
  assert.equal(validate("https://8.8.8.8/push"), true);
  assert.equal(validate("https://203.0.113.55/push"), true);
  assert.equal(validate("https://999.999.999.999/x"), false, "أوكتيت خارج النطاق");
});
