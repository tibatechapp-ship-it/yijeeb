// Yijeeb TOFU Guard — KWAEN-4 الموجة الثانية (CR-002/CR-003/CR-013)
// العنوان = SHA-256(pubkey) مثبت خادمًا وعميلًا (YJ-XXXX-XXXX-XXXX).
// هذا الحارس هو نقطة التحقق العنواني الوحيدة في العميل: كل مفاتيح الأقران
// القادمة من الخادم (أعضاء المجموعات، أطراف DM، قوائم القصص) تمر عبره
// قبل أي لفّ أو تأسيس تشفير.
//
// CR-013 (الموجة الثانية): الحارس السابق في app.js كان يستدعي
// YijIdentity.deriveAddress() — وهي async — بدون await، فكانت المقارنة
// Promise===string تعيد false دائمًا ⇒ «رفض شامل» يمنع لفّ أي مفتاح
// نهائيًا (ثغرة أدمجت مع الموجة الأولى ولم تلتقطها الاختبارات الخادمية
// لأن الحارس عميل بحت). هذا الملف يجعل الدلالة async صريحة ويضيف
// عقود اختبار node تلتقط انزلاق المزامنة هذا نهائيًا.
//
// يعمل في المتصفح (window.YijTofu) وفي Node (module.exports) للاختبارات.
const YijTofu = (() => {
  /**
   * فحص عنواني نقي: يقرر هل يوثق بمفتاح قرن قادم من الخادم.
   * @param {string} publicKey مفتاح عام base64
   * @param {string} address العنوان المعلن المقترن (YJ-…)
   * @param {(pk:string)=>Promise<string>} deriveAddress دالة الاشتقاق (حقن للاختبار)
   * @returns {Promise<{ok:boolean, reason:string}>}
   */
  async function peerKeyStatus(publicKey, address, deriveAddress) {
    if (!publicKey || !address) {
      return { ok: false, reason: "missing public key or declared address" };
    }
    let derived;
    try {
      derived = await deriveAddress(publicKey);
    } catch (e) {
      return { ok: false, reason: "deriveAddress failed: " + ((e && e.message) || "unknown") };
    }
    // ملاحظة CR-013: المقارنة بعد await حصرًا — مقارنة قبلها تلتقط Promise لا القيمة
    if (derived !== address) {
      return { ok: false, reason: "address derivation mismatch" };
    }
    return { ok: true, reason: "address match" };
  }

  /** قرار ثقة مباشر — يغلف peerKeyStatus للمواضع التي تريد true/false حصرًا */
  async function shouldTrustPeer(publicKey, address, deriveAddress) {
    return (await peerKeyStatus(publicKey, address, deriveAddress)).ok;
  }

  return { peerKeyStatus, shouldTrustPeer };
})();

if (typeof window !== "undefined") window.YijTofu = YijTofu;
if (typeof module !== "undefined" && module.exports) module.exports = YijTofu;
