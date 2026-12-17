// مفاتيح تسجيل صالحة (نقطة P-256 على المنحنى) — الخادم يرفض الهويات العشوائية
const { generateKeyPairSync } = require("crypto");
function validPubKey() {
  return generateKeyPairSync("ec", { namedCurve: "prime256v1" })
    .publicKey.export({ type: "spki", format: "der" }).toString("base64");
}
function validPubRaw() {
  // raw 65 بايت (0x04‖X‖Y) — الشكل الذي ينتجه العميل عبر WebCrypto exportKey("raw")
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = publicKey.export({ format: "jwk" });
  return Buffer.concat([Buffer.from([0x04]),
    Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]).toString("base64");
}
module.exports = { validPubKey, validPubRaw };
