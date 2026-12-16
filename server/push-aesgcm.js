"use strict";
/* ============================================================
   F5-ت14: تشفير حمولة الإشعارات بنمط UnifiedPush aesgcm (Draft 4 — نمط Mercurygram)
   ECDH P-256 (مفتاح مؤقت ↔ مفتاح نقطة الوصول) + HKDF-SHA256 (ملح 16 بايت)
   → AES-128-GCM. بوابة UnifiedPush ذاتية الاستضافة ترى المعتم فقط، والواجهة
   الأندرويدية المستقبلية تفك بمفتاح endpoint الخاص.
   ملاحظة تدقيق صريحة: الثوابت التشفيرية (ECDH P-256 + HKDF-SHA256 بمعلومات
   draft-4 + AES-128-GCM بملح 16 بايت) مطابقة للنمط الموثق، وأسماء حقول
   التغليف (ep/salt/iv/ct بترميز base64url) تتبع أمثلة draft-4 الشائعة؛
   التطابق الميداني مع بوابة حقيقية (ntfy ذاتية) يُتحقق منه عند ربط الواجهة
   الأندرويدية. مسار VAPID القائم لا يُمس — تشفير النقل مضمّن في مواصفته.
   ============================================================ */
const cryptoNode = require("node:crypto");

const INFO = "UnifedPush aesgcm"; // ثابت draft-4 حرفيًا كما في المرجع
const SALT_LEN = 16;
const IV_LEN = 12;
const KEY_LEN = 16;

const b64u = (buf) => Buffer.from(buf).toString("base64url");
const unb64u = (s) => Buffer.from(String(s), "base64url");

// مفتاح نقطة الوصول: نقطة خام 65 بايت (0x04‖X‖Y) أو SPKI DER — كلاهما مقبول
function toPublicKey(raw) {
  const buf = Buffer.from(raw);
  if (buf.length === 65 && buf[0] === 0x04) {
    const jwk = {
      kty: "EC", crv: "P-256",
      x: b64u(buf.subarray(1, 33)), y: b64u(buf.subarray(33, 65)),
    };
    return cryptoNode.createPublicKey({ key: jwk, format: "jwk" });
  }
  return cryptoNode.createPublicKey({ key: buf, format: "der", type: "spki" });
}

function rawPoint(pubKeyObj) {
  const jwk = pubKeyObj.export({ format: "jwk" });
  return Buffer.concat([Buffer.from([0x04]), unb64u(jwk.x), unb64u(jwk.y)]);
}

function deriveKey(shared, salt) {
  return Buffer.from(cryptoNode.hkdfSync("sha256", shared, salt, Buffer.from(INFO, "utf8"), KEY_LEN));
}

// الناشر يشفّر حمولة JSON تحت مفتاح نقطة الوصول العام
function encryptPayload(endpointPub, payloadObj, opts = {}) {
  const salt = opts.salt || cryptoNode.randomBytes(SALT_LEN);
  const eph = opts.ephemeral || cryptoNode.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const shared = cryptoNode.diffieHellman({ privateKey: eph.privateKey, publicKey: toPublicKey(endpointPub) });
  const key = deriveKey(shared, salt);
  const iv = cryptoNode.randomBytes(IV_LEN);
  const c = cryptoNode.createCipheriv("aes-128-gcm", key, iv);
  const body = Buffer.concat([c.update(Buffer.from(JSON.stringify(payloadObj), "utf8")), c.final()]);
  return {
    ep: b64u(rawPoint(eph.publicKey)),
    salt: b64u(salt),
    iv: b64u(iv),
    ct: b64u(Buffer.concat([body, c.getAuthTag()])),
  };
}

// المستقبل (البوابة/العميل الأندرويدي) يفك بمفتاح endpoint الخاص
function decryptPayload(endpointPriv, envelope) {
  const { ep, salt, iv, ct } = envelope || {};
  if (!ep || !salt || !iv || !ct) throw new Error("bad envelope");
  const shared = cryptoNode.diffieHellman({
    privateKey: endpointPriv && endpointPriv.asymmetricKeyType
      ? endpointPriv
      : cryptoNode.createPrivateKey({ key: endpointPriv, format: "der", type: "pkcs8" }),
    publicKey: toPublicKey(unb64u(ep)),
  });
  const key = deriveKey(shared, unb64u(salt));
  const body = unb64u(ct);
  if (body.length <= 16) throw new Error("ciphertext too short");
  const tag = body.subarray(body.length - 16);
  const enc = body.subarray(0, body.length - 16);
  // تثبيت طول البصمة 16 — درس المراجعة: بلا authTagLength يقبل tag مقصوصًا
  const d = cryptoNode.createDecipheriv("aes-128-gcm", key, unb64u(iv), { authTagLength: 16 });
  d.setAuthTag(tag);
  const pt = Buffer.concat([d.update(enc), d.final()]);
  return JSON.parse(pt.toString("utf8"));
}

// زوج مفاتيح endpoint بتنسيق موحد للنشر والاختبار
function endpointKeypair() {
  const { publicKey, privateKey } = cryptoNode.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return {
    publicKeyRaw: rawPoint(publicKey),
    privateKeyDer: privateKey.export({ format: "der", type: "pkcs8" }),
  };
}

module.exports = { encryptPayload, decryptPayload, endpointKeypair, INFO, SALT_LEN, IV_LEN, KEY_LEN };
