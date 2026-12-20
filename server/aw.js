"use strict";
/* ============================================================
   hardening-r2 م3: غلاف المعالجات غير المتزامنة (aw = async wrapper)

   المشكلة المُثبتة بالمراجعة: Express 4.x لا يلتقط رفض الوعد داخل
   معالجات المسار async — الرفض يتجاوز Express، يلتقطه
   process.on("unhandledRejection") في server.js (سجل فقط وقتها؛ أصبح
   خروجًا رشيقًا في الإنتاج بعد YJ4-023)، فبقى
   الطلب معلقًا بلا استجابة إلى الأبد (مقبس مفتوح + انتظار العميل
   حتى انتهاء مهلته). المحفزات الواقعية: ENOSPC عند كتابة مرفق،
   فشل bcrypt على hash تالف في القاعدة، أي استثناء غير متوقع
   بعد أول await في المعالج.

   aw يحوّل أي رفض إلى next(err) فيهبط إلى security.errorHandler
   الموحد (500 أو err.status) — استجابة فورية، سجل منظم، بلا تعليق.

   القاعدة الجديدة يفرضها tests/async-hardening.test.js بنيويًا:
   كل سطر يفتح معالجًا بـ `async (req` في server.js/auth.js/google.js
   يجب أن يكون مغلّفًا بـaw( — وإلا فشل الاختبار قبل المراجعة.
   ============================================================ */
module.exports = function aw(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
};
