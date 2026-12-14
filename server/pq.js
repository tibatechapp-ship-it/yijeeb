"use strict";
/* ============================================================
   F5-ت10: أرضية ما بعد الكم — هجين ML-KEM-768 + ECDH
   - KEM أصلي عبر node:crypto (Node ≥ 24 / OpenSSL ≥ 3.5): بلا مكتبات خارجية،
     ciphertext = 1088 بايت وسر مشترك = 32 بايت (FIPS 203، ML-KEM-768).
   - الدمج الهجين: HKDF-SHA256 على ikm = len(ECDH)‖ECDH‖len(KEM)‖KEM — الترتيب
     جزء من العقد (لا قابلية تبديل)، وملح النطاق ملزم بالإصدار.
   - كل شيء خلف PQ_ENABLED=1 (معطل افتراضيًا) حتى تدقيق النواقل المرجعية الرسمية؛
     جانب العميل (WASM) مؤجل لقرار مكتبة مدققة وفق docs/design-f5-f6.md.
   ============================================================ */
const cryptoNode = require("node:crypto");
const { promisify } = require("node:util");

// TYB-8: فحص القدرة — ML-KEM يتطلب Node ≥ 24 (OpenSSL ≥ 3.5). الإصدارات الأقدم لا تملك
// encapsulate/decapsulate وكان promisify(undefined) يعطل تحميل الوحدة نفسها حتى مع
// PQ_ENABLED=0. الآن تُحمَّل الوحدة بأمان في أي إصدار وتُعطَّل PQ برسالة واضحة.
function pqSupported() {
  return typeof cryptoNode.encapsulate === "function" && typeof cryptoNode.decapsulate === "function";
}
const encapsulateKem = pqSupported() ? promisify(cryptoNode.encapsulate) : null;
const decapsulateKem = pqSupported() ? promisify(cryptoNode.decapsulate) : null;

function pqEnabled() {
  return process.env.PQ_ENABLED === "1" && pqSupported();
}

function mlKemKeypair() {
  if (!pqSupported()) throw new Error("ML-KEM غير مدعوم في هذه البيئة — يتطلب Node ≥ 24 (OpenSSL ≥ 3.5)");
  const { publicKey, privateKey } = cryptoNode.generateKeyPairSync("ml-kem-768");
  return {
    publicKey: Buffer.from(publicKey.export({ format: "der", type: "spki" })),
    privateKey: Buffer.from(privateKey.export({ format: "der", type: "pkcs8" })),
  };
}

// تغليف سر مشترك تحت مفتاح KEM عام — يعيده المالك فقط بفك التغليف
async function mlKemEncapsulate(publicKeyDer) {
  if (!pqSupported()) throw new Error("ML-KEM غير مدعوم في هذه البيئة — يتطلب Node ≥ 24 (OpenSSL ≥ 3.5)");
  const pk = cryptoNode.createPublicKey({ key: publicKeyDer, format: "der", type: "spki" });
  const { sharedKey, ciphertext } = await encapsulateKem(pk);
  return { ss: Buffer.from(sharedKey), ct: Buffer.from(ciphertext) };
}

async function mlKemDecapsulate(privateKeyDer, ct) {
  if (!pqSupported()) throw new Error("ML-KEM غير مدعوم في هذه البيئة — يتطلب Node ≥ 24 (OpenSSL ≥ 3.5)");
  const sk = cryptoNode.createPrivateKey({ key: privateKeyDer, format: "der", type: "pkcs8" });
  const sharedKey = await decapsulateKem(sk, Buffer.from(ct)); // التوقيع: (key, ciphertext)
  return Buffer.from(sharedKey);
}

const HYBRID_SALT = Buffer.from("yijeeb-pq-hybrid-v1", "utf8");

function lenPrefixed(buf) {
  const l = Buffer.alloc(4);
  l.writeUInt32BE(buf.length, 0);
  return Buffer.concat([l, buf]);
}

// الدمج الهجين — مفتاح جلسة 32 بايت من (ECDH ثم KEM) بفصل أطوال صريح
function hybridCombine(ecdhSecret, kemSecret, infoStr = "yijeeb-session") {
  const ikm = Buffer.concat([
    lenPrefixed(Buffer.from(ecdhSecret)),
    lenPrefixed(Buffer.from(kemSecret)),
  ]);
  return Buffer.from(cryptoNode.hkdfSync("sha256", ikm, HYBRID_SALT, Buffer.from(String(infoStr), "utf8"), 32));
}

// راحة عالية المستوى: جلسة هجينة كاملة — المرسل يغلف سر KEM لمفتاح الطرف العام
async function hybridSession(peerKemPubDer, ecdhSecret, infoStr) {
  const { ss, ct } = await mlKemEncapsulate(peerKemPubDer);
  return { key: hybridCombine(ecdhSecret, ss, infoStr), ct };
}

// فتح الجلسة عند المالك: فك تغليف سر KEM ثم نفس الدمج الهجين
async function hybridSessionOpen(myKemPrivDer, ct, ecdhSecret, infoStr) {
  const ss = await mlKemDecapsulate(myKemPrivDer, ct);
  return hybridCombine(ecdhSecret, ss, infoStr);
}

module.exports = {
  pqEnabled, pqSupported, mlKemKeypair, mlKemEncapsulate, mlKemDecapsulate,
  hybridCombine, hybridSession, hybridSessionOpen,
};
