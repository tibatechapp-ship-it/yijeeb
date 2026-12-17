"use strict";
/* ============================================================
   M3.3 — ما بعد الكم من الإثبات إلى الإنتاج المتدرج:
   1) توافق متقاطع بين التنفيذين على العقد الهجين نفسه:
      noble (حزمة العميل) ↔ node:crypto الخادمي — encapsulate/decapsulate
      وhybridCombine (WebCrypto HKDF ↔ node hkdfSync) بايت-ببايت.
   2) سلم الترقية التلقائي: بلا PQ = كلاسيكي، بPQ = dpqw1 بلا إجراء مستخدم،
      توافق خلفي كامل (كلاسيكي يبقى يفك)، ورفض الأغلفة الضعيفة/المعبوثة.
   3) خادم حي: نشر مفتاح PQ للجهاز (تحقق طول صارم) + ظهوره في قائمة أجهزة
      الطرف + قبول key-wrap الهجين.
   ============================================================ */
const { test, describe } = require("node:test");
const { validPubKey } = require("./helpers/valid-key");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { spawn } = require("child_process");
const C = require("../../app/crypto.js");
const F = require("../../app/fanout.js");

const pq = require("../pq");

const b64e = (u8) => Buffer.from(u8).toString("base64");
const b64d = (s) => Buffer.from(String(s), "base64");

// المكون نفسه عبر require مباشر (نفس الإصدار المثبت في المستودع = حزمة العميل)
// — نمط M0.3 المثبت في giftwrap-pq.test.js للتوافق بين التنفيذين
const nobleKem = require("@noble/post-quantum/ml-kem.js");

// بيئة متصفح وهمية: حزمة العميل داخل window — PQ_VENDOR يقرؤها بحرص عند كل نداء
global.window = { YijPQ: {
  keygen: () => nobleKem.ml_kem768.keygen(),
  encapsulate: (pk) => nobleKem.ml_kem768.encapsulate(pk),
  decapsulate: (ct, sk) => nobleKem.ml_kem768.decapsulate(ct, sk),
} };
function loadVendor() {
  return global.window.YijPQ;
}


describe("M3.3 — توافق متقاطع: noble (العميل) ↔ node:crypto (الخادم)", () => {
  test("encapsulate بنoble يُفك بnode:crypto على نفس المفاتيح — والعكس", async () => {
    const noble = loadVendor();
    // اتجاه أ: خام من node (ذيل SPKI) → تغليف بنoble → فك بnode — السر واحد
    const kp = pq.mlKemKeypair();
    const rawPub = kp.publicKey.subarray(kp.publicKey.length - 1184);
    const { cipherText, sharedSecret } = noble.encapsulate(new Uint8Array(rawPub));
    assert.equal(cipherText.length, 1088);
    const ssNode = await pq.mlKemDecapsulate(kp.privateKey, cipherText);
    assert.equal(Buffer.from(sharedSecret).toString("hex"), ssNode.toString("hex"), "سر noble = سر node");
    // اتجاه ب: مفتاح noble (خام) → SPKI بقالب node → تغليف بnode → فك بنoble — السر واحد
    const nk = noble.keygen();
    const hdr = kp.publicKey.subarray(0, kp.publicKey.length - 1184);
    const spki = Buffer.concat([hdr, nk.publicKey]);
    const enc2 = await pq.mlKemEncapsulate(spki);
    const ssN = noble.decapsulate(new Uint8Array(enc2.ct), nk.secretKey);
    assert.equal(enc2.ss.toString("hex"), Buffer.from(ssN).toString("hex"), "سر node = سر noble");
  });

  test("hybridCombine الخادمي = hybridKey العميل (WebCrypto) — عبر تشفير وفك متقاطعين", async () => {
    const ecdh = crypto.randomBytes(32);
    const kem = crypto.randomBytes(32);
    // العميل يشتق مفتاحه بWebCrypto ويشفّر — الخادم يشتق بنفس العقد بnode ويفك
    const clientKey = await C.hybridKey(new Uint8Array(ecdh), new Uint8Array(kem), "yijeeb-device-wrap-dpqw1");
    const serverKey = pq.hybridCombine(ecdh, kem, "yijeeb-device-wrap-dpqw1");
    const iv = crypto.randomBytes(12);
    const pt = Buffer.from("نقطة عقد الدمج", "utf8");
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: new Uint8Array(iv), additionalData: new Uint8Array(Buffer.from("aad")) },
      clientKey, new Uint8Array(pt)
    );
    const d = crypto.createDecipheriv("aes-256-gcm", serverKey, iv);
    d.setAAD(Buffer.from("aad"));
    d.setAuthTag(Buffer.from(ct).subarray(Buffer.from(ct).length - 16));
    const out = Buffer.concat([d.update(Buffer.from(ct).subarray(0, Buffer.from(ct).length - 16)), d.final()]);
    assert.equal(out.toString("utf8"), "نقطة عقد الدمج", "مفتاح العميل = مفتاح الخادم بايت-ببايت");
    // info مختلف → مفتاح مختلف (فصل السياقات جزء من العقد)
    const other = pq.hybridCombine(ecdh, kem, "yijeeb-session");
    assert.notEqual(serverKey.toString("hex"), other.toString("hex"));
  });
});

describe("M3.3 — سلم الترقية التلقائي وتوافق الخلف ورفض الضعيف", () => {
  const noble = loadVendor();
  const mkPair = async () => {
    const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const pub = b64e(new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey)));
    const priv = b64e(new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey)));
    return { pub, priv };
  };

  test("الاختيار التلقائي: بلا pqk أو بلا حزمة = classic، وبها = dpqw1 (بلا إجراء مستخدم)", async () => {
    assert.equal(C.pickWrapPath({ id: "dev-1", pk: "x" }), "classic");
    assert.equal(C.pickWrapPath({ id: "dev-1", pk: "x", pqk: b64e(new Uint8Array(1184)) }), "dpqw1"); // الحزمة محمّلة هنا
  });

  test("دورة كاملة: wrapForDevicePQ → unwrapFromDevicePQ = النص الأصلي", async () => {
    const A = await mkPair(), B = await mkPair();
    const pqB = noble.keygen();
    const payload = await C.wrapForDevicePQ(A.priv, A.pub, B.pub, b64e(pqB.publicKey), "سر-الرسالة-هنا");
    assert.equal(payload.f, "dpqw1");
    assert.ok(payload.kc.length >= 100, "حقل kc لنص KEM موجود");
    assert.ok(F.validEntry(F.buildEntry({ id: "peer-device-01" }, payload)), "العنصر يمر تحقق fanout");
    const pt = await C.unwrapFromDevicePQ(payload, B.priv, b64e(pqB.secretKey), B.pub);
    assert.equal(pt, "سر-الرسالة-هنا");
  });

  test("توافق خلفي كامل: التغليفة الكلاسيكية (بلا f/kc) تبقى تعمل بجانب الهجينة", async () => {
    const A = await mkPair(), B = await mkPair();
    const classic = await C.wrapForDevice(A.priv, A.pub, B.pub, "كلاسيكي");
    assert.equal(classic.f, undefined);
    assert.equal(await C.unwrapFromDevice(classic, B.priv), "كلاسيكي");
    // وكلاهما يعيشان في الحاوية ذاتها بأجهزة مختلفة
    const pqB = noble.keygen();
    const hybrid = await C.wrapForDevicePQ(A.priv, A.pub, B.pub, b64e(pqB.publicKey), "هجين");
    const e1 = F.buildEntry({ id: "dev-classic-01" }, classic);
    const e2 = F.buildEntry({ id: "dev-hybrid-001" }, hybrid);
    const container = F.attach({ v: 2, w: { t: "th", rh: { dh: "x", pn: 0, n: 0 }, ct: "c", iv: "i" } }, [e1, e2]);
    assert.ok(F.findEntry(container, "dev-classic-01"), "الكلاسيكية موجودة");
    assert.ok(F.findEntry(container, "dev-hybrid-001"), "الهجينة موجودة");
    assert.equal(F.findEntry(container, "dev-hybrid-001").f, "dpqw1");
    assert.equal(await C.unwrapFromDevice(classic, B.priv), "كلاسيكي");
    assert.equal(await C.unwrapFromDevicePQ(hybrid, B.priv, b64e(pqB.secretKey), B.pub), "هجين");
  });

  test("رفض الأغلفة الضعيفة/المعبوثة: تحريف kc = رفض ضمني، تحريف wk = رفض GCM، f شاذ = رفض تحقق", async () => {
    const A = await mkPair(), B = await mkPair();
    const pqB = noble.keygen();
    const payload = await C.wrapForDevicePQ(A.priv, A.pub, B.pub, b64e(pqB.publicKey), "نص");
    // 1) تحريف بايت في نص KEM — الرفض الضمني يغير السر → GCM يفشل
    const kcBad = Buffer.from(b64d(payload.kc)); kcBad[0] ^= 0x01;
    await assert.rejects(() => C.unwrapFromDevicePQ({ ...payload, kc: b64e(kcBad) }, B.priv, b64e(pqB.secretKey), B.pub));
    // 2) تحريف النص المعتم — GCM يفشل
    const wkBad = Buffer.from(b64d(payload.wrapped_key)); wkBad[0] ^= 0x01;
    await assert.rejects(() => C.unwrapFromDevicePQ({ ...payload, wrapped_key: b64e(wkBad) }, B.priv, b64e(pqB.secretKey), B.pub));
    // 3) جهاز آخر يفتح غلافًا ليس له = رفض
    const other = await mkPair();
    const pqOther = noble.keygen();
    await assert.rejects(() => C.unwrapFromDevicePQ(payload, other.priv, b64e(pqOther.secretKey), other.pub));
    // 4) f شاذ: buildEntry يسقطه صمتًا (لا يصل السلك أصلاً) وvalidEntry يرفضه صراحة
    const dropped = F.buildEntry({ id: "dev-badflag-01" }, { ...payload, f: "legacy-v0" });
    assert.equal(dropped.f, undefined, "العلم الغريب لا يدخل السلك");
    assert.equal(F.validEntry({ did: "dev-badflag-01", wk: payload.wrapped_key, iv: payload.iv, spk: payload.sender_public_key, f: "legacy-v0", kc: payload.kc }), false,
      "صيغة مجهولة تُرفض تحققًا صريحًا");
  });
});

describe("M3.3 — خادم حي: نشر مفتاح PQ وظهوره لدى الطرف وقبول التغليفة الهجينة", () => {
  const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-pqroll-"));
  const PORT = 3260;
  const BASE = `http://127.0.0.1:${PORT}`;
  let child = null;
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));

  const api = async (p, { method = "GET", body, token } = {}) => {
    const r = await fetch(BASE + p, {
      method,
      headers: { "Content-Type": "application/json", ...(token ? { Authorization: "Bearer " + token } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    return { status: r.status, data: await r.json().catch(() => null) };
  };

  let U = null;
  const noble = loadVendor();

  test("تشغيل الخادم المعزول", async () => {
    child = spawn(process.execPath, [path.join(__dirname, "..", "server.js")], {
      cwd: path.join(__dirname, ".."),
      env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "x".repeat(32), PUSH_BATCH_MS: "0" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    for (let i = 0; i < 80; i++) {
      try { const r = await fetch(BASE + "/health"); if (r.ok) return; } catch { /* */ }
      await wait(100);
    }
    throw new Error("server did not start");
  });

  test("تسجيل بجهاز + نشر مفتاح PQ: صحيح يُقبل، تالف/مبتور يُرفض بتحقق صارم", async () => {
    const reg = await api("/api/auth/register", {
      method: "POST",
      body: { username: "pq_owner_" + Date.now().toString(36), password: "secret123", publicKey: validPubKey(), device: { id: "pq-dev-1", name: "هاتف", platform: "Android", public_key: "D".repeat(120) } },
    });
    assert.equal(reg.status, 200);
    U = { token: reg.data.token, username: reg.data.user.username };
    const pqPub = b64e(noble.keygen().publicKey);
    const ok = await api("/api/auth/devices/pq-key", { method: "POST", token: U.token, body: { pqKey: pqPub } });
    assert.equal(ok.status, 200);
    // مبتور/طويل/غير base64 → 400
    assert.equal((await api("/api/auth/devices/pq-key", { method: "POST", token: U.token, body: { pqKey: pqPub.slice(0, 1000) } })).status, 400);
    assert.equal((await api("/api/auth/devices/pq-key", { method: "POST", token: U.token, body: { pqKey: "x".repeat(1578) } })).status, 400);
    // بلا مصادقة → 401
    assert.equal((await api("/api/auth/devices/pq-key", { method: "POST", body: { pqKey: pqPub } })).status, 401);
  });

  test("قائمة أجهزة الطرف تظهر pqk — والkey-wrap الهجين يقبلها الخادم", async () => {
    const peer = await api("/api/auth/register", { method: "POST", body: { username: "pq_peer_" + Date.now().toString(36), password: "secret123", publicKey: validPubKey() } });
    const conv = await api("/api/conversations", { method: "POST", token: U.token, body: { type: "dm", members: [peer.data.user.username] } });
    const list = await api(`/api/conversations/${conv.data.id}/devices`, { token: peer.data.token });
    assert.equal(list.status, 200);
    const row = (list.data.devices || []).find((d) => d.id === "pq-dev-1");
    assert.ok(row, "جهاز المالك ظاهر للطرف");
    assert.ok(typeof row.pqk === "string" && row.pqk.length > 1000, "مفتاح PQ العام ظاهر للطرف (مادة عامة)");
    // key-wrap هجين (بحقلي kc/f) يقبل — والشاذ يرفض
    const payload = { wrapped_key: b64e(crypto.randomBytes(40)), iv: b64e(crypto.randomBytes(12)), sender_public_key: "C".repeat(120), kc: b64e(crypto.randomBytes(1088)), f: "dpqw1" };
    const wrapOk = await api("/api/auth/devices/key-wrap", {
      method: "POST", token: peer.data.token,
      body: { deviceId: "pq-dev-1", fromDeviceId: "pq-dev-1", payload },
    });
    assert.ok([200, 404].includes(wrapOk.status), "200 عند تطابق المرسل، 404 إن لم يسجل مفتاح مرسل — لا 400 شكلًا");
    const wrapBad = await api("/api/auth/devices/key-wrap", {
      method: "POST", token: peer.data.token,
      body: { deviceId: "pq-dev-1", fromDeviceId: "pq-dev-1", payload: { ...payload, f: "legacy-v0" } },
    });
    assert.equal(wrapBad.status, 400, "صيغة شاذة تُرفض تحققًا");
  });

  test("إيقاف الخادم", async () => {
    if (child) { child.kill(); await new Promise((r) => { child.on("exit", r); setTimeout(r, 1200); }); }
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
    assert.ok(true);
  });
});
