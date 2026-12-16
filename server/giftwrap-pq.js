"use strict";
/* ============================================================
   M0.3: غلاف هجين ما بعد الكم `pqw1` — X25519 + ML-KEM-768 على مستوى الأسلاك
   إثبات المفهوم الموثق في docs/adr/ADR-002 (القضية #13، المرحلة 0).

   البناء فوق أرضية F5-ت10 (server/pq.js):
   - KEM أصلي عبر node:crypto — يتطلب Node ≥ 24 (OpenSSL ≥ 3.5)، فحص القدرة جاهز فيه.
   - الساقان: ssX = X25519(مؤقت_المرسل، عام_X25519_المستقبل) و
     ssK = ML-KEM-768 encapsulate(عام_KEM_المستقبل) — ct=1088 بايت وss=32 بايت (FIPS 203).
   - الدمج الهجين: pq.hybridCombine(ssX, ssK, INFO) — HKDF-SHA256 بطول-مسبق،
     الترتيب جزء من العقد: مهاجم كمّي يكسر X25519 يبقى عالقًا عند KEM،
     ومهاجم كلاسيكي يكسر KEM يبقى عالقًا عند ECDH.
   - AAD يربط: نطاق الصيغة + المفتاح المؤقت + نص معتم KEM + مفاتيح المستقبل المنشورة
     — عبث بالترويسة أو إعادة وسام غلاف لصيغة أخرى = رفض فك.
   - الرفض الضمني: عبث بـkemCt ينتج سرًا مغايرًا (implicit rejection) فيفشل GCM.
   - نقطة حقن kemSealFn: تسمح بإثبات التوافق بين التنفيذين — الختم بمكتبة الويب
     (@noble/post-quantum) والفتح بـnode:crypto الأصلي على الغلاف نفسه.
   - AES-256-GCM بوسام 16 بايت مثبت صراحة (درس authTagLength من جولة المراجعة).
   ============================================================ */
const cryptoNode = require("node:crypto");
const pq = require("./pq");

const PREFIX = "pqw1";
const INFO = "yijeeb-giftwrap-pqw1";
const AAD_DOMAIN = Buffer.from("yijeeb-pqw1-v1", "utf8");
const KEM_CT_LEN = 1088;      // FIPS 203 ML-KEM-768
const PQ_PUB_RAW_LEN = 1184;  // المفتاح العام الخام لـ ML-KEM-768
const PQ_PRIV_RAW_LEN = 2400; // المفتاح الخاص الخام لـ ML-KEM-768
const X_RAW_LEN = 32;
const NONCE_LEN = 12;
const TAG_LEN = 16;

function b64u(buf) { return Buffer.from(buf).toString("base64url"); }
function unb64u(s) { return Buffer.from(String(s), "base64url"); }

// ===== قوالب SPKI الثابتة (بنية ثابتة لنوع المفتاح — تُستخرج مرة واحدة) =====
let X_TEMPLATE = null;
let PQ_TEMPLATE = null;
function xTemplate() {
  if (!X_TEMPLATE) {
    const spki = cryptoNode.generateKeyPairSync("x25519").publicKey.export({ format: "der", type: "spki" });
    X_TEMPLATE = Buffer.from(spki.subarray(0, spki.length - X_RAW_LEN));
  }
  return X_TEMPLATE;
}
function pqTemplate() {
  if (!PQ_TEMPLATE) {
    const der = pq.mlKemKeypair().publicKey;
    PQ_TEMPLATE = Buffer.from(der.subarray(0, der.length - PQ_PUB_RAW_LEN));
  }
  return PQ_TEMPLATE;
}

function x25519ImportRawPub(raw) {
  if (!Buffer.isBuffer(raw) || raw.length !== X_RAW_LEN) throw new Error("مفتاح X25519 عام غير صالح");
  return cryptoNode.createPublicKey({ key: Buffer.concat([xTemplate(), raw]), format: "der", type: "spki" });
}
function pqDerFromRaw(raw) {
  if (!Buffer.isBuffer(raw) || raw.length !== PQ_PUB_RAW_LEN) throw new Error("مفتاح ML-KEM عام غير صالح");
  return Buffer.concat([pqTemplate(), raw]);
}
function pqRawFromDer(spkiDer) {
  if (!Buffer.isBuffer(spkiDer) || spkiDer.length < PQ_PUB_RAW_LEN + 2) throw new Error("SPKI لـML-KEM غير صالح");
  return Buffer.from(spkiDer.subarray(spkiDer.length - PQ_PUB_RAW_LEN));
}
function x25519ImportPriv(der) {
  return cryptoNode.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

// ===== حزمة مفاتيح المستقبل (تُنشر مع الهوية وتوثَّق رقم الأمان عليها) =====
function createPqBundle() {
  if (!pq.pqSupported()) throw new Error("ML-KEM غير مدعوم في هذه البيئة — يتطلب Node ≥ 24 (OpenSSL ≥ 3.5)");
  const x = cryptoNode.generateKeyPairSync("x25519");
  const xSpki = x.publicKey.export({ format: "der", type: "spki" });
  const kem = pq.mlKemKeypair();
  return {
    x25519PubRaw: Buffer.from(xSpki.subarray(xSpki.length - X_RAW_LEN)),
    x25519PrivDer: Buffer.from(x.privateKey.export({ format: "der", type: "pkcs8" })),
    mlkemPubDer: Buffer.from(kem.publicKey),
    mlkemPubRaw: pqRawFromDer(Buffer.from(kem.publicKey)),
    mlkemPrivDer: Buffer.from(kem.privateKey),
  };
}

// ===== AAD الربط — كل ما يحفر الهوية والجلسة =====
function aadFor(eXPubRaw, kemCt, recipXPubRaw, recipPqPubRaw) {
  return Buffer.concat([AAD_DOMAIN, eXPubRaw, kemCt, recipXPubRaw, recipPqPubRaw]);
}

// ===== الختم — غلاف هجين كامل من طرف إلى الطرف الآخر =====
function defaultKemSeal(pubRaw) { return pq.mlKemEncapsulate(pqDerFromRaw(pubRaw)); }

async function sealPqw1({ recipient, plaintext, kemSealFn = defaultKemSeal }) {
  if (!pq.pqSupported()) throw new Error("ML-KEM غير مدعوم في هذه البيئة — يتطلب Node ≥ 24 (OpenSSL ≥ 3.5)");
  if (!recipient || !Buffer.isBuffer(recipient.x25519PubRaw) || !Buffer.isBuffer(recipient.mlkemPubRaw))
    throw new TypeError("مستقبل بلا حزمة مفاتيح صالحة");
  if (!Buffer.isBuffer(plaintext)) throw new TypeError("plaintext يجب أن يكون Buffer");
  if (plaintext.length === 0) throw new TypeError("غلاف بلا نص مرفوض — الحاوية لا تنقل فارغًا");

  // الساق الكلاسيكي: ECDH بمفتاح X25519 مؤقت جديد لكل غلاف (forward secrecy للغلاف)
  const eX = cryptoNode.generateKeyPairSync("x25519");
  const eXSpki = eX.publicKey.export({ format: "der", type: "spki" });
  const eXPubRaw = Buffer.from(eXSpki.subarray(eXSpki.length - X_RAW_LEN));
  const ssX = Buffer.from(cryptoNode.diffieHellman({
    privateKey: eX.privateKey,
    publicKey: x25519ImportRawPub(recipient.x25519PubRaw),
  }));

  // الساق الكمي: تغليف ML-KEM-768 نحو مفتاح المستقبل المنشور
  const { ss: ssK, ct: kemCt } = await kemSealFn(recipient.mlkemPubRaw);
  if (!Buffer.isBuffer(ssK) || ssK.length !== 32 || !Buffer.isBuffer(kemCt) || kemCt.length !== KEM_CT_LEN)
    throw new Error("ناتج KEM خارج العقد — رفض الختم");

  // الدمج الهجين ثم AES-256-GCM بوسام مثبت
  const key = pq.hybridCombine(ssX, ssK, INFO);
  const nonce = cryptoNode.randomBytes(NONCE_LEN);
  const aad = aadFor(eXPubRaw, kemCt, recipient.x25519PubRaw, recipient.mlkemPubRaw);
  const cipher = cryptoNode.createCipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_LEN });
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  const envelope = [PREFIX, b64u(eXPubRaw), b64u(kemCt), b64u(nonce), b64u(ct), b64u(tag)].join(":");
  return { envelope };
}

// ===== الفتح — غير متزامن (فك التغليف غير المتزامن)، والأAD يُعاد بناؤه من البايتات لا من ادعاء =====
async function openPqw1({ recipient, envelope }) {
  if (!recipient || !Buffer.isBuffer(recipient.x25519PubRaw) || !Buffer.isBuffer(recipient.mlkemPubRaw) ||
      !Buffer.isBuffer(recipient.x25519PrivDer) || !Buffer.isBuffer(recipient.mlkemPrivDer))
    throw new TypeError("مستقبل بلا حزمة مفاتيح كاملة");
  if (typeof envelope !== "string") throw new TypeError("envelope يجب أن يكون نصًا");

  const parts = envelope.split(":");
  if (parts.length !== 6 || parts[0] !== PREFIX) throw new Error("رفض: غلاف ليس pqw1 أو مقاطع ناقصة");
  let eXPubRaw, kemCt, nonce, ct, tag;
  try {
    eXPubRaw = unb64u(parts[1]); kemCt = unb64u(parts[2]);
    nonce = unb64u(parts[3]); ct = unb64u(parts[4]); tag = unb64u(parts[5]);
  } catch { throw new Error("رفض: ترويسة بترميز غير صالح"); }
  if (eXPubRaw.length !== X_RAW_LEN) throw new Error("رفض: مفتاح مؤقت بطول خاطئ");
  if (kemCt.length !== KEM_CT_LEN) throw new Error("رفض: نص معتم KEM مبتور أو طول خاطئ");
  if (nonce.length !== NONCE_LEN) throw new Error("رفض: nonce بطول خاطئ");
  if (tag.length !== TAG_LEN) throw new Error("رفض: وسام بطول خاطئ");

  // الساقان عند المستقبل
  const ssX = Buffer.from(cryptoNode.diffieHellman({
    privateKey: x25519ImportPriv(recipient.x25519PrivDer),
    publicKey: x25519ImportRawPub(eXPubRaw),
  }));
  const ssK = await pq.mlKemDecapsulate(recipient.mlkemPrivDer, kemCt); // الرفض الضمني عند العبث

  const key = pq.hybridCombine(ssX, ssK, INFO);
  const aad = aadFor(eXPubRaw, kemCt, recipient.x25519PubRaw, recipient.mlkemPubRaw);
  const decipher = cryptoNode.createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_LEN });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    // خطأ GCM الخام غير مقروء — رسالة رفض موحدة تغطي كل أسباب فشل المصادقة
    throw new Error("رفض: غلاف تالف — فشل المصادقة (وسام أو AAD أو مفاتيح غير مطابقة)");
  }
}

// ===== قياس الأداء — الأرقام تُوثق في ADR-002 =====
async function benchmarkPqw1(iters = 40) {
  const bundle = createPqBundle();
  const pt = cryptoNode.randomBytes(1024);
  for (let i = 0; i < 3; i++) { // تسخين
    const env = (await sealPqw1({ recipient: bundle, plaintext: pt })).envelope;
    await openPqw1({ recipient: bundle, envelope: env });
  }
  let sealMs = 0, openMs = 0, envBytes = 0;
  for (let i = 0; i < iters; i++) {
    let t0 = performance.now();
    const { envelope } = await sealPqw1({ recipient: bundle, plaintext: pt });
    sealMs += performance.now() - t0;
    envBytes = envelope.length;
    t0 = performance.now();
    await openPqw1({ recipient: bundle, envelope });
    openMs += performance.now() - t0;
  }
  return {
    iters,
    sealMsAvg: Math.round((sealMs / iters) * 1000) / 1000,
    openMsAvg: Math.round((openMs / iters) * 1000) / 1000,
    envelopeBytes: envBytes,
  };
}

module.exports = {
  PREFIX, INFO, KEM_CT_LEN, PQ_PUB_RAW_LEN, PQ_PRIV_RAW_LEN, X_RAW_LEN,
  createPqBundle, sealPqw1, openPqw1, benchmarkPqw1,
  pqDerFromRaw, pqRawFromDer,
};
