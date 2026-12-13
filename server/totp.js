"use strict";
/* ============================================================
   TOTP — RFC 6238 (HOTP: RFC 4226) — صفر اعتماديات
   بدل speakeasy/otpauth: تنفيذ معياري مباشر على node:crypto —
   نفس الوظيفة بلا اعتماديات جديدة، ومُتحقق منه بنواقل RFC الرسمية
   (Appendix D من RFC 4226 وشهادات RFC 6238).
   HMAC-SHA1 · 6 أرقام · خطوة 30 ثانية · نافذة ±1 افتراضيًا.
   ============================================================ */
const crypto = require("crypto");

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; // RFC 4648

function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

/** يقبل أحرفًا صغيرة/كبيرة وحذف المحارف الفارغة و"=" — يرمي على غير base32 */
function base32Decode(str) {
  const s = String(str || "").toUpperCase().replace(/[=\s-]/g, "");
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of s) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error("رموز base32 غير صالحة");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** سر جديد 160-بت base32 (توصية RFC 4226 §4) */
function generateSecret() {
  return base32Encode(crypto.randomBytes(20));
}

function hotp(secretBase32, counter, digits = 6) {
  const key = base32Decode(secretBase32);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac("sha1", key).update(msg).digest();
  // القطع الديناميكي — RFC 4226 §5.3
  const offset = hmac[hmac.length - 1] & 0x0f;
  const bin =
    ((hmac[offset] & 0x7f) << 24) |
    (hmac[offset + 1] << 16) |
    (hmac[offset + 2] << 8) |
    hmac[offset + 3];
  return String(bin % 10 ** digits).padStart(digits, "0");
}

/** تحقق بمقارنة زمنية ثابتة داخل نافذة ±window (افتراضي 1 = ±30 ثانية) */
function totpVerify(token, secretBase32, { window = 1, step = 30, digits = 6, now = Date.now() } = {}) {
  if (typeof token !== "string" || !/^\d{6}$/.test(token.trim())) return false;
  const t = token.trim();
  const counter = Math.floor(now / 1000 / step);
  for (let w = -window; w <= window; w++) {
    const candidate = hotp(secretBase32, counter + w, digits);
    const a = Buffer.from(t);
    const b = Buffer.from(candidate);
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) return true;
  }
  return false;
}

/** رابط otpauth:// لتطبيقات المصادقة (Google Authenticator وغيرها) */
function otpauthUri(account, secretBase32, { issuer = "Yijeeb", digits = 6, period = 30 } = {}) {
  const label = encodeURIComponent(`${issuer}:${account}`);
  const q = new URLSearchParams({
    secret: secretBase32,
    issuer,
    algorithm: "SHA1",
    digits: String(digits),
    period: String(period),
  });
  return `otpauth://totp/${label}?${q.toString()}`;
}

module.exports = { base32Encode, base32Decode, generateSecret, hotp, totpVerify, otpauthUri };
