// ============================================================
// Yijeeb M4.3 — سجل التطبيقات المصغرة الموقّع (webxdc موقعة)
// كل تطبيق مصغّر مدمج يملك: بيان أذونات معلن + بصمة مصدر + توقيع
// ECDSA P-256 بمفتاح البناء (مولد عند البناء، خام في السجل).
// التحقق قبل التشغيل: بصمة المصدر الحالية == الموقعة، وإلا يُرفض
// الإطلاق فورًا — وأذونات التطبيق تُعرض في الواجهة قبل التفعيل.
// المدمجة توقَّع وقت البناء عبر scripts/sign-webxdc.mjs (مفتاح البناء
// في البيئة) — والسجل يحمل المفتاح العام المرجعي.
// يعمل في المتصفح (window.YijXdcSign) وفي Node (module.exports).
// ============================================================
const YijXdcSign = (() => {
  const enc = new TextEncoder();

  // الأذونات المعلنة المسموح بها حصرًا — أي إذن غريب يرفض التحقق
  const KNOWN_PERMISSIONS = ["storage", "host-postMessage", "no-network"];

  async function genRegistryKeypair() {
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    return {
      pub: b64(await crypto.subtle.exportKey("raw", kp.publicKey)),
      priv: b64(await crypto.subtle.exportKey("pkcs8", kp.privateKey)),
    };
  }

  async function importPriv(pkcs8B64) {
    return crypto.subtle.importKey("pkcs8", unb64(pkcs8B64), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  }
  async function importPub(rawB64) {
    return crypto.subtle.importKey("raw", unb64(rawB64), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  }

  async function sha256B64(text) {
    const buf = await crypto.subtle.digest("SHA-256", enc.encode(String(text)));
    return b64(new Uint8Array(buf));
  }

  // ما يُوقَّع: هوية التطبيق + بصمة مصدره + أذوناته — لا شيء آخر
  function signingPayload(app) {
    return JSON.stringify({ id: app.id, srcHash: app.srcHash, permissions: [...app.permissions].sort(), v: 1 });
  }

  async function signEntry(registryPrivB64, app) {
    if (!app || typeof app.id !== "string" || !app.srcHash || !Array.isArray(app.permissions)) {
      throw new Error("مدخل سجل غير مكتمل");
    }
    for (const p of app.permissions) {
      if (!KNOWN_PERMISSIONS.includes(p)) throw new Error("إذن غير معلوم: " + p);
    }
    const key = await importPriv(registryPrivB64);
    const sig = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" }, key, enc.encode(signingPayload(app))
    );
    return { ...app, sig: b64(new Uint8Array(sig)) };
  }

  // التحقق قبل التشغيل: الأذونات معلومة + المصدر الحالي يطابق الموقّع + التوقيع صحيح
  async function verifyEntry(registryPubB64, app, currentSourceText) {
    if (!app || typeof app.sig !== "string") return { ok: false, reason: "بلا توقيع" };
    if (!Array.isArray(app.permissions) || app.permissions.some((p) => !KNOWN_PERMISSIONS.includes(p))) {
      return { ok: false, reason: "أذونات غير معلنة" };
    }
    // v4-د2: الفحص fail-closed — تمرير مصدر غير متاح كان يتخطى فحص البصمة كليًا
    // (التوقيع يغطي srcHash المُسجَّل قديمًا لا المصدر الحالي) فيمر تامبرُ مصدره تغيّر
    if (typeof currentSourceText !== "string") return { ok: false, reason: "المصدر غير متاح — فحص البصمة إلزامي" };
    const current = await sha256B64(currentSourceText);
    if (current !== app.srcHash) return { ok: false, reason: "المصدر الحالي يخالف الموقّع" };
    const key = await importPub(registryPubB64);
    const ok = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, key, unb64(app.sig), enc.encode(signingPayload(app))
    );
    return ok ? { ok: true, permissions: app.permissions } : { ok: false, reason: "توقيع غير صحيح" };
  }

  function b64(buf) {
    const u = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let s = "";
    for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000));
    return (typeof btoa === "function" ? btoa(s) : Buffer.from(u).toString("base64"));
  }
  function unb64(s) {
    return (typeof atob === "function"
      ? Uint8Array.from(atob(String(s)), (c) => c.charCodeAt(0))
      : new Uint8Array(Buffer.from(String(s), "base64")));
  }

  return { KNOWN_PERMISSIONS, genRegistryKeypair, sha256B64, signEntry, verifyEntry, signingPayload };
})();

if (typeof window !== "undefined") window.YijXdcSign = YijXdcSign;
if (typeof module !== "undefined" && module.exports) module.exports = YijXdcSign;
