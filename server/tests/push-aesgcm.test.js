"use strict";
/* ============================================================
   اختبارات F5-ت14: تشفير حمولة الإشعارات بنمط UnifiedPush aesgcm
   (دورة كاملة عبر مفتاح endpoint حقيقي — بلا شبكة)
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const A = require("../push-aesgcm.js");

describe("F5-ت14: دورة تشفير/فك كاملة", () => {
  test("الحمولة تُستعاد حرفيًا عبر مفتاح endpoint الصحيح", () => {
    const ep = A.endpointKeypair();
    const payload = { title: "يجيب", body: "رسالة جديدة", data: { tk: "abc123", messageId: "42" } };
    const env = A.encryptPayload(ep.publicKeyRaw, payload);
    assert.ok(env.ep && env.salt && env.iv && env.ct, "غلاف مكتمل الحقول");
    assert.equal(env.salt.length, 22, "ملح 16 بايت بترميز base64url");
    const out = A.decryptPayload(ep.privateKeyDer, env);
    assert.deepEqual(out, payload);
  });

  test("نقطة خام 65 بايت وSPKI DER يُقبلان كليهما", () => {
    const cryptoNode = require("node:crypto");
    const payload = { a: 1 };
    const ep = A.endpointKeypair();
    assert.deepEqual(A.decryptPayload(ep.privateKeyDer, A.encryptPayload(ep.publicKeyRaw, payload)), payload, "نقطة خام");
    const pair = cryptoNode.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const der = pair.publicKey.export({ format: "der", type: "spki" });
    const priv = pair.privateKey.export({ format: "der", type: "pkcs8" });
    assert.deepEqual(A.decryptPayload(priv, A.encryptPayload(der, payload)), payload, "SPKI DER");
  });

  test("مفتاح مستقبل خاطئ → فشل المصادقة (لا فك)", () => {
    const ep1 = A.endpointKeypair();
    const ep2 = A.endpointKeypair();
    const env = A.encryptPayload(ep1.publicKeyRaw, { secret: "x" });
    assert.throws(() => A.decryptPayload(ep2.privateKeyDer, env));
  });

  test("عبث بالحمولة أو بالملح → فشل الوسم", () => {
    const ep = A.endpointKeypair();
    const env = A.encryptPayload(ep.publicKeyRaw, { secret: "y" });
    const tampered = { ...env, ct: env.ct.slice(0, -4) + "AAAA" };
    assert.throws(() => A.decryptPayload(ep.privateKeyDer, tampered));
    const wrongSalt = { ...env, salt: require("node:crypto").randomBytes(16).toString("base64url") };
    assert.throws(() => A.decryptPayload(ep.privateKeyDer, wrongSalt));
  });

  test("غلاف ناقص الحقول يُرفض صراحة", () => {
    const ep = A.endpointKeypair();
    assert.throws(() => A.decryptPayload(ep.privateKeyDer, { ep: "x", salt: "y" }));
    assert.throws(() => A.decryptPayload(ep.privateKeyDer, null));
  });
});
