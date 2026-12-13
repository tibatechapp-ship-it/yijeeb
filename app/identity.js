// Yijeeb Identity — التقنية 2: العنوان المشتق من المفتاح العام (YJ-XXXX-XXXX-XXXX)
// فكرة Logos/Databag: عنوان حتمي = SHA-256(المفتاح العام) — لا يمكن انتحاله
// لأنه دالة رياضية للمفتاح، ويُحسب محليًا للعرض ويعاد التحقق منه من الخادم.
// يعمل في المتصفح (window.YijIdentity) وفي Node (module.exports) للاختبارات.
const YijIdentity = (() => {
  const enc = new TextEncoder();

  const b64ToBytes = (s) => {
    if (typeof atob === "function") return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
    return Uint8Array.from(Buffer.from(s, "base64"));
  };

  async function sha256Hex(bytes) {
    const d = await crypto.subtle.digest("SHA-256", bytes);
    return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  /** عنوان حتمي من مفتاح عام base64 — نفس الخوارزمية المطبقة في server/address.js */
  async function deriveAddress(publicKeyB64) {
    if (typeof publicKeyB64 !== "string" || !publicKeyB64.length) throw new Error("missing public key");
    const hex = (await sha256Hex(b64ToBytes(publicKeyB64))).slice(0, 12).toUpperCase();
    return "YJ-" + hex.match(/.{4}/g).join("-");
  }

  /** تطبيع إدخال المستخدم: أحرف كبيرة، بلا فراغات، والصيغة YJ-XXXX-XXXX-XXXX */
  function normalizeAddress(input) {
    const s = String(input || "").trim().toUpperCase().replace(/\s+/g, "");
    return /^YJ-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/.test(s) ? s : null;
  }

  return { deriveAddress, normalizeAddress };
})();

if (typeof window !== "undefined") window.YijIdentity = YijIdentity;
if (typeof module !== "undefined" && module.exports) module.exports = YijIdentity;
