"use strict";
/* ============================================================
   P0 مراجعة 2026-12 — عقد تأسيس X3DH في app.js (جانب البادئ):
   كان كل فشل (شبكة/توقيع/شكل/استثناء) يعيد null ويسقط صامتًا إلى
   ECDH(هوية،هوية) — خفض تشفيري. العقد الجديد:
   1) fetchPeerBundle: الردّ {exists:false} وحده «لا bundle» موثق ⇒ null مشروع؛
      فشل النقل/المصادقة يُرمى كما هو (حجب نقطة النهاية لا يجبر الخفض).
   2) tryEstablishX3DH: null فقط عند «لا bundle»؛ bundle حاضر ناقص أو
      بتوقيع غير صالح أو أي استثناء ⇒ رَمي (فشل مغلق).
   3) ensureRatchetThreads: الرَمي ⇒ علم state.ratchetEstablishFailed + false
      بلا خيط قديم صامت؛ «لا bundle» ⇒ خيط قديم مشروع؛ النجاح يمسح العلم.
   4) sealEnvelope: العلم حاضر ⇒ منع الإرسال وحدث مرئي، والحشو والمسار القديم
      لا يُلمسان؛ بلا علم ⇒ المسار القديم يعمل (محادثات بلا دعم/مجموعات)؛
      وحاجز PR #39 (رتشة جاهزة ثم فشل ختم) محفوظ عليه حارس.
   5) حارس بنيوي: لا swallow في الدالتين التأسيسيتين.
   الدوال تُستخرج من app/app.js بموازنة الأقواس وتُشغَّل بحقن اعتماديات وهمية —
   نمط الحارس البنيوي المعتمد (async-hardening) دون تحميل app.js كاملًا في Node.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");

const APP_SRC = fs.readFileSync(path.join(__dirname, "../../app/app.js"), "utf8");
// ADR-010 م2: طبقة prekey المستخرجة — fetchPeerBundle من الوحدة لا من app.js
const YijPrekeysMod = require("../../app/prekeys.js");

// استخراج دالة بالاسم مع موازنة الأقواس — لا أحرف { } غير متوازنة في نصوص
// هذه الدوال أو تعليقاتها (مُتحقق منه في الاختبار البنيوي أدناه)
function extractFn(name) {
  const marker = "async function " + name + "(";
  const start = APP_SRC.indexOf(marker);
  assert.notEqual(start, -1, "الدالة موجودة في app.js: " + name);
  const open = APP_SRC.indexOf("{", start);
  let depth = 0;
  let end = -1;
  for (let i = open; i < APP_SRC.length; i++) {
    if (APP_SRC[i] === "{") depth++;
    else if (APP_SRC[i] === "}") { depth--; if (depth === 0) { end = i; break; } }
  }
  assert.notEqual(end, -1, "أقواس متوازنة للدالة: " + name);
  return APP_SRC.slice(start, end + 1);
}

const GLUE = [
  extractFn("tryEstablishX3DH"),
  extractFn("ensureRatchetThreads"),
  extractFn("sealEnvelope"),
].join("\n");

const CONV = { id: "c1", type: "dm", peerPublicKey: "PEERPK" };
const VALID_BUNDLE = {
  exists: true,
  signing_pubkey: "SGPUB",
  spk: { kid: "spk-kid", spki: "SPKSPKI", sig: "SIG" },
  opk: { kid: "opk-kid", spki: "OPKSPKI" },
};

function mkSelf() {
  const events = [];
  return { events, dispatchEvent(e) { events.push(e); }, addEventListener() {} };
}
class FakeCustomEvent {
  constructor(type, opts) { this.type = type; this.detail = opts && opts.detail; }
}

// حقن اعتماديات الوحدة المستخرجة — كل اختبر يبني عالمه الطازج
function build(deps) {
  const names = ["api", "state", "YijCrypto", "YijRatchet", "YijPrekeys", "showSecWarn", "CustomEvent", "self", "console", "myThreadId", "ratchetSKFor", "sealRatchet"];
  const fn = new Function(...names, GLUE + "\nreturn { fetchPeerBundle: YijPrekeys.fetchPeerBundle, tryEstablishX3DH, ensureRatchetThreads, sealEnvelope };");
  const full = {
    api: async () => { throw new Error("net down"); },
    state: { activeConv: CONV, myKeys: { privateKey: "ikPriv", publicKey: "ikPub" }, x3dhPending: {}, ratchetEstablishFailed: {}, ratchetReady: false },
    YijCrypto: {
      PADDING_BUCKETS: [64, 512],
      padToBucket: () => ({ container: "PAD" }),
      encrypt: async () => ({ ciphertext: "CT", iv: "IV" }),
      genKeypair: async () => ({ publicKey: "EKpub", privateKey: "EKpriv" }),
      isValidP256Raw: () => true,
      verifyEcdsaRaw: async () => true,
      unb64: (s) => s,
    },
    YijRatchet: {
      loadState: async () => null,
      saveState: async () => {},
      trimThreads: async () => {},
      initInitiator: async (sk, dh) => ({ sk, dh, tag: "thread" }),
      x3dhInitiator: async (x) => { void x; return "SK"; },
    },
    showSecWarn: () => {},
    CustomEvent: FakeCustomEvent,
    self: mkSelf(),
    console: { error() {}, warn() {}, log() {} },
    myThreadId: () => "tA",
    ratchetSKFor: () => "SKlegacy",
    sealRatchet: async () => null,
    YijPrekeys: YijPrekeysMod,
    ...deps,
  };
  YijPrekeysMod.init({ state: full.state, api: full.api, ensureDeviceKeypair: async () => null });
  const mod = fn(...names.map((n) => full[n]));
  mod.state = full.state; // كشف كائن الحالة الحقيقي المستخدم — للتحقق من العلم
  mod.self = full.self;   // كشف حوض الأحداث — للتحقق من البث
  return mod;
}

// ===== 1) fetchPeerBundle — العقد ثلاثي =====
test("fetchPeerBundle: فشل النقل يُرمى حرفيًا — لا تحويل صامت إلى null", async () => {
  const sb = build({});
  await assert.rejects(() => sb.fetchPeerBundle("PEERPK"), /net down/);
});

test("fetchPeerBundle: {exists:false} وحده «لا دعم» الموثق ⇒ null، والحزمة السليمة تُعاد كما هي", async () => {
  const sb = build({ api: async () => ({ exists: false }) });
  assert.equal(await sb.fetchPeerBundle("PEERPK"), null);
  const sb2 = build({ api: async () => VALID_BUNDLE });
  assert.deepEqual(await sb2.fetchPeerBundle("PEERPK"), VALID_BUNDLE);
});

// ===== 2) tryEstablishX3DH — null فقط عند «لا bundle» =====
test("tryEstablishX3DH: لا bundle موثق ⇒ null (المسار القديم مشروع حصرًا هنا)", async () => {
  const sb = build({ api: async () => ({ exists: false }) });
  assert.equal(await sb.tryEstablishX3DH(CONV), null);
});

test("tryEstablishX3DH: فشل الشبكة يُرمى — لا خفض صامت", async () => {
  const sb = build({ api: async () => { throw new Error("net down"); } });
  await assert.rejects(() => sb.tryEstablishX3DH(CONV), /net down/);
});

test("tryEstablishX3DH: bundle ناقص الحقول ⇒ رَمي", async () => {
  const sb = build({ api: async () => ({ exists: true, signing_pubkey: "SGPUB", spk: null }) });
  await assert.rejects(() => sb.tryEstablishX3DH(CONV), /ناقص/);
  const sb2 = build({ api: async () => ({ exists: true, spk: VALID_BUNDLE.spk }) });
  await assert.rejects(() => sb2.tryEstablishX3DH(CONV), /ناقص/);
});

test("tryEstablishX3DH: SPK خارج المنحنى ⇒ رَمي", async () => {
  const sb = build({
    api: async () => VALID_BUNDLE,
    YijCrypto: {
      genKeypair: async () => ({ publicKey: "EKpub", privateKey: "EKpriv" }),
      isValidP256Raw: () => false,
      verifyEcdsaRaw: async () => true,
      unb64: (s) => s,
    },
  });
  await assert.rejects(() => sb.tryEstablishX3DH(CONV), /المنحنى/);
});

test("tryEstablishX3DH: توقيع SPK غير صالح ⇒ رَمي (كان null صامتًا — P0)", async () => {
  const sb = build({
    api: async () => VALID_BUNDLE,
    YijCrypto: {
      genKeypair: async () => ({ publicKey: "EKpub", privateKey: "EKpriv" }),
      isValidP256Raw: () => true,
      verifyEcdsaRaw: async () => false,
      unb64: (s) => s,
    },
  });
  await assert.rejects(() => sb.tryEstablishX3DH(CONV), /توقيع SPK غير صالح/);
});

test("tryEstablishX3DH: نجاح مع OPK — رأس تأسيس كامل ومدخلات اشتقاق صحيحة", async () => {
  const calls = { x3dh: [], init: [] };
  const sb = build({
    api: async () => VALID_BUNDLE,
    YijRatchet: {
      loadState: async () => null,
      saveState: async () => {},
      trimThreads: async () => {},
      initInitiator: async (sk, dh) => { calls.init.push({ sk, dh }); return { tag: "thread" }; },
      x3dhInitiator: async (x) => { calls.x3dh.push(x); return "SK"; },
    },
  });
  const est = await sb.tryEstablishX3DH(CONV);
  assert.equal(calls.x3dh.length, 1);
  assert.deepEqual(calls.x3dh[0], {
    ikPriv: "ikPriv", ikPeerPub: "PEERPK",
    ekPriv: "EKpriv", spkPeerPub: "SPKSPKI", opkPeerPub: "OPKSPKI",
  });
  assert.deepEqual(calls.init, [{ sk: "SK", dh: "SPKSPKI" }]);
  assert.deepEqual(est.header, { v: 1, ek: "EKpub", spk: "spk-kid", opk: "opk-kid" });
  assert.equal(est.state.tag, "thread");
});

test("tryEstablishX3DH: نفاد OPK ⇒ مسار ثلاثي مشروع ورأس بلا opk", async () => {
  const calls = { x3dh: [] };
  const sb = build({
    api: async () => ({ ...VALID_BUNDLE, opk: null }),
    YijRatchet: {
      loadState: async () => null,
      saveState: async () => {},
      trimThreads: async () => {},
      initInitiator: async () => ({ tag: "thread" }),
      x3dhInitiator: async (x) => { calls.x3dh.push(x); return "SK"; },
    },
  });
  const est = await sb.tryEstablishX3DH(CONV);
  assert.equal(calls.x3dh[0].opkPeerPub, null);
  assert.equal(est.header.opk, null);
});

// ===== 3) ensureRatchetThreads — فشل مغلق vs خيط قديم مشروع =====
test("ensureRatchetThreads: فشل شبكة ⇒ false + علم + حدث، بلا خيط قديم صامت", async () => {
  const skCalls = [];
  const saveCalls = [];
  const sb = build({
    api: async () => { throw new Error("net down"); },
    YijRatchet: {
      loadState: async () => null,
      saveState: async (...a) => { saveCalls.push(a); },
      trimThreads: async () => {},
      initInitiator: async () => ({ tag: "legacy" }),
      x3dhInitiator: async () => "SK",
    },
    ratchetSKFor: () => { skCalls.push(1); return "SKlegacy"; },
  });
  const ok = await sb.ensureRatchetThreads(CONV);
  assert.equal(ok, false);
  assert.match(String(sb.state.ratchetEstablishFailed["c1"]), /net down/);
  assert.equal(skCalls.length, 0, "لا خيط قديم صامت عند فشل التأسيس");
  assert.equal(saveCalls.length, 0);
  const ev = sb.self.events.find((e) => e.type === "yijeeb:x3dh-establishment-failed");
  assert.ok(ev, "حدث مرئي للتأسيس الفاشل");
  assert.equal(ev.detail.convId, "c1");
});

test("ensureRatchetThreads: لا bundle موثق ⇒ خيط قديم مشروع بلا علم", async () => {
  const saveCalls = [];
  const sb = build({
    api: async () => ({ exists: false }),
    YijRatchet: {
      loadState: async () => null,
      saveState: async (...a) => { saveCalls.push(a); },
      trimThreads: async () => {},
      initInitiator: async (sk, dh) => ({ sk, dh, tag: "legacy" }),
      x3dhInitiator: async () => "SK",
    },
  });
  const ok = await sb.ensureRatchetThreads(CONV);
  assert.equal(ok, true);
  assert.equal(sb.state.ratchetEstablishFailed["c1"], undefined, "لا علم عند لا دعم");
  assert.deepEqual(saveCalls[0], ["c1", "tA", { sk: "SKlegacy", dh: "PEERPK", tag: "legacy" }]);
});

test("ensureRatchetThreads: نجاح بعد فشل ⇒ العلم يُمسح ورأس التأسيس محفوظ", async () => {
  let fail = true;
  const sb = build({
    api: async () => { if (fail) throw new Error("net down"); return VALID_BUNDLE; },
    YijRatchet: {
      loadState: async () => null,
      saveState: async () => {},
      trimThreads: async () => {},
      initInitiator: async () => ({ tag: "thread" }),
      x3dhInitiator: async () => "SK",
    },
  });
  assert.equal(await sb.ensureRatchetThreads(CONV), false);
  assert.ok(sb.state.ratchetEstablishFailed["c1"]);
  fail = false;
  const ok = await sb.ensureRatchetThreads(CONV);
  assert.equal(ok, true);
  assert.equal(sb.state.ratchetEstablishFailed["c1"], undefined, "النجاح يمسح العلم");
  assert.deepEqual(sb.state.x3dhPending["c1"], { v: 1, ek: "EKpub", spk: "spk-kid", opk: "opk-kid" });
});

test("ensureRatchetThreads: فشل حفظ الحالة (عقد PR #39) ⇒ علم أيضًا — لا إرسال فوق حالة غير محفوظة", async () => {
  const sb = build({
    api: async () => VALID_BUNDLE,
    YijRatchet: {
      loadState: async () => null,
      saveState: async () => { throw new Error("storage full"); },
      trimThreads: async () => {},
      initInitiator: async () => ({ tag: "thread" }),
      x3dhInitiator: async () => "SK",
    },
  });
  assert.equal(await sb.ensureRatchetThreads(CONV), false);
  assert.match(String(sb.state.ratchetEstablishFailed["c1"]), /storage full/);
});

// ===== 4) sealEnvelope — العلم يمنع الإرسال، وبلا علم المسار القديم يعمل =====
test("sealEnvelope: علم التأسيس الفاشل ⇒ منع الإرسال وحدث مرئي، والحشو والمسار القديم لا يُلمسان", async () => {
  const calls = { pad: 0, encrypt: 0, sealRatchet: 0 };
  const sb = build({
    state: {
      activeConv: CONV, myKeys: { privateKey: "ikPriv" }, x3dhPending: {},
      ratchetEstablishFailed: { c1: "net down" }, ratchetReady: false,
    },
    YijCrypto: {
      PADDING_BUCKETS: [64, 512],
      padToBucket: () => { calls.pad++; return { container: "PAD" }; },
      encrypt: async () => { calls.encrypt++; return { ciphertext: "CT", iv: "IV" }; },
    },
    sealRatchet: async () => { calls.sealRatchet++; return { ciphertext: "CT", iv: "IV" }; },
  });
  await assert.rejects(() => sb.sealEnvelope({ k: "text" }), /refusing legacy fallback/);
  assert.equal(calls.pad, 0, "الحاجز قبل الحشو — لا عمل زائد");
  assert.equal(calls.encrypt, 0, "لا تشفير بهوية ثابتة بعد فشل التأسيس");
  assert.equal(calls.sealRatchet, 0);
  assert.ok(sb.self.events.some((e) => e.type === "yijeeb:x3dh-establishment-failed"), "حدث مرئي");
});

test("sealEnvelope: بلا علم ⇒ المسار القديم يعمل (محادثات بلا دعم/مجموعات)", async () => {
  const encryptCalls = [];
  const sb = build({
    YijCrypto: {
      PADDING_BUCKETS: [64, 512],
      padToBucket: () => ({ container: "PAD" }),
      encrypt: async (...a) => { encryptCalls.push(a); return { ciphertext: "CT", iv: "IV" }; },
    },
  });
  const env = await sb.sealEnvelope({ k: "text" });
  assert.deepEqual(env, { ciphertext: "CT", iv: "IV" });
  assert.equal(encryptCalls.length, 1);
});

test("sealEnvelope: رتشة جاهزة ثم فشل ختم ⇒ حاجز PR #39 قائم (حارس انحدار)", async () => {
  const sb = build({
    state: {
      activeConv: CONV, myKeys: { privateKey: "ikPriv" }, x3dhPending: {},
      ratchetEstablishFailed: {}, ratchetReady: true,
    },
    sealRatchet: async () => null,
  });
  await assert.rejects(() => sb.sealEnvelope({ k: "text" }), /refusing legacy fallback/);
  assert.ok(sb.self.events.some((e) => e.type === "yijeeb:ratchet-send-blocked"), "حدث PR #39 محفوظ");
});

test("sealEnvelope: رتشة جاهزة وختم ناجح ⇒ يعاد المظروف من الرتشة", async () => {
  const sb = build({
    state: {
      activeConv: CONV, myKeys: { privateKey: "ikPriv" }, x3dhPending: {},
      ratchetEstablishFailed: {}, ratchetReady: true,
    },
    sealRatchet: async () => ({ ciphertext: "RCT", iv: "RIV" }),
  });
  assert.deepEqual(await sb.sealEnvelope({ k: "text" }), { ciphertext: "RCT", iv: "RIV" });
});

// ===== 5) حارس بنيوي — لا swallow في الدالتين التأسيسيتين =====
test("حارس بنيوي: fetchPeerBundle وtryEstablishX3DH بلا try/catch ابتلاع", () => {
  // ADR-010 م2: fetchPeerBundle في prekeys.js المستخرجة، وtryEstablishX3DH في app.js
  const PK_SRC = fs.readFileSync(path.join(__dirname, "../../app/prekeys.js"), "utf8");
  for (const [name, src0] of [["fetchPeerBundle", PK_SRC], ["tryEstablishX3DH", APP_SRC]]) {
    const marker = "async function " + name + "(";
    const start = src0.indexOf(marker);
    assert.notEqual(start, -1, "الدالة موجودة في مصدرها: " + name);
    const open = src0.indexOf("{", start);
    let depth = 0, end = -1;
    for (let i = open; i < src0.length; i++) {
      if (src0[i] === "{") depth++;
      else if (src0[i] === "}") { depth--; if (depth === 0) { end = i; break; } }
    }
    const src = src0.slice(start, end + 1);
    assert.ok(!/catch/.test(src), name + " خالية من الابتلاع — الأخطاء تصل ensureRatchetThreads");
  }
});
