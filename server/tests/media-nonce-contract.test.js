"use strict";
/* ============================================================
   P1 مراجعة 2026-12-19 — عقد مفاتيح الوسائط لكل مكالمة (fail-closed):
   المشاكل الموثقة قبل الإصلاح:
   1) app/media-e2ee.js كان يعامل nonce حاضرًا فاسدًا كغياب ⇒ ملح فارغ
      صامت = مفاتيح v1 ثابتة تتكرر عبر المكالمات.
   2) app.js انتظر nonce الطرف 6 ثوانٍ أعمى بينما الإجابة تصل عند قبول
      المستقبل (رنين بشري يتجاوز 6 ثوانٍ عاديًا) ⇒ مفاتيح v1 لدى المتصل
      ومفاتيح لكل مكالمة لدى المستقبل ⇒ تعارض ومكالمة صامتة ميتة.
   3) mn المستقبل كان يُقبل أي نص غير فارغ بلا تحقق hex-64 ⇒ عبث يخفض صامتًا.
   العقد الجديد:
   1) المكتبة: حاضر فاسد ⇒ رمي؛ غياب الاثنين ⇒ v1 توافقًا موثقًا؛ علم perCallKeys معلن.
   2) التفاوض: mv:2 معلن في العرض/الإجابة؛ mn يُتحقق hex-64 حصرًا؛ الانتظار
      بانتظار إشارة الطرف لا مؤقّت أعمى؛ mv:2 بلا nonce صالح مستحيل من مرسل
      مشروع (العميل الجديد يرسل hex-64 دائمًا والقديم لا يرسل شيئًا) ⇒ رمي
      ⇒ إنهاء المكالمة بلطف، لا مسار v1 خفي.
   الاختبارات: حواجز بنيوية على مصدر app.js + سلوك الدوال المستخرجة بموازنة
   الأقواس وحقن اعتماديات وهمية (نمط async-hardening / x3dh-fail-closed).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");

const APP_SRC = fs.readFileSync(path.join(__dirname, "../../app/app.js"), "utf8");

function extractFn(name) {
  let start = APP_SRC.indexOf("async function " + name + "(");
  if (start === -1) start = APP_SRC.indexOf("function " + name + "(");
  assert.notEqual(start, -1, "الدالة موجودة في app.js: " + name);
  // القوس الأول قد يكون فك معاملات ({ from, ... }) — تُوازن أقواس المعاملات أولًا
  // ثم يُؤخذ أول { بعدها كجسم الدالة فعلًا
  const parenOpen = APP_SRC.indexOf("(", start);
  let pDepth = 0;
  let parenClose = -1;
  for (let i = parenOpen; i < APP_SRC.length; i++) {
    if (APP_SRC[i] === "(") pDepth++;
    else if (APP_SRC[i] === ")") { pDepth--; if (pDepth === 0) { parenClose = i; break; } }
  }
  assert.notEqual(parenClose, -1, "قوسا المعاملات متوازنان للدالة: " + name);
  const open = APP_SRC.indexOf("{", parenClose);
  let depth = 0;
  let end = -1;
  for (let i = open; i < APP_SRC.length; i++) {
    if (APP_SRC[i] === "{") depth++;
    else if (APP_SRC[i] === "}") { depth--; if (depth === 0) { end = i; break; } }
  }
  assert.notEqual(end, -1, "أقواس متوازنة للدالة: " + name);
  return APP_SRC.slice(start, end + 1);
}

const HEX64 = "a".repeat(64);

/* ============ الحواجز البنيوية على مصدر app.js ============ */
test("بنيوي: العرض والإجابة يحملان mn وmv:2 معًا — إعلان صريح لإصدار مفاتيح الوسائط", () => {
  const offer = APP_SRC.match(/state\.socket\.emit\("call:offer"[^;]*;/);
  const answer = APP_SRC.match(/state\.socket\.emit\("call:answer"[^;]*;/);
  assert.ok(offer, "سطر إرسال العرض موجود");
  assert.ok(answer, "سطر إرسال الإجابة موجود");
  assert.match(offer[0], /mn: call\.mediaNonce/, "العرض يحمل nonce المتصل");
  assert.match(offer[0], /mv: 2/, "العرض يعلن mv:2");
  assert.match(answer[0], /mn: call\.mediaNonce/, "الإجابة تحمل nonce المستقبل");
  assert.match(answer[0], /mv: 2/, "الإجابة تعلن mv:2");
});

test("بنيوي: انتظار بانتظار إشارة الطرف لا مؤقّت أعمى — وحاجز mv:2 بلا nonce يرمي قبل الاشتقاق", () => {
  // الحلقة الأعمى القديمة (6 ثوانٍ على !remoteNonce) أُزيلت: قبول بعد 6 ثوانٍ كان
  // ينتج v1 لدى المتصل وللمكالمة لدى المستقبل — تعارض مفاتيح صامت.
  assert.doesNotMatch(APP_SRC, /i < 120 && !call\.remoteNonce/, "لا مؤقّت أعمى 6 ثوانٍ على remoteNonce");
  const waitLoop = APP_SRC.match(/for \(let i = 0; i < 900 && call\.mediaMv === null; i\+\+\)/);
  assert.ok(waitLoop, "الانتظار مشروط بإشارة الطرف (mediaMv) لا بعدّاد أعمى");
  // الحاجز قبل deriveKeys داخل وعد المفاتيح
  const keysBlock = APP_SRC.match(/const keysP = \(async \(\) => \{[\s\S]*?\}\)\(\);/);
  assert.ok(keysBlock, "كتلة وعد المفاتيح موجودة");
  const block = keysBlock[0];
  const tamperAt = block.indexOf("call.mediaMv >= 2 && !call.remoteNonce");
  const deriveAt = block.indexOf("YijMedia.deriveKeys");
  const throwAt = block.indexOf("throw new Error");
  assert.ok(tamperAt !== -1, "حاجز mv:2 بلا nonce صالح موجود");
  assert.ok(throwAt !== -1 && throwAt < deriveAt, "الحاجز يرمي قبل الاشتقاق — لا مسار v1 خفي بعده");
  // الفشل المرئي: وعد المفاتيح المرفوض ينهي المكالمة (لا ابتلاع صامت)
  assert.match(APP_SRC, /keysP\.catch\(/, "وعد المفاتيح له معالج رفض معلن");
});

test("بنيوي: تحقق hex-64 صارم على مركزي الاستقبال + mv مفكوك في المعالجين", () => {
  // كان أي نص غير فارغ يُقبل كnonce — القيمة المشوهة تُنزَّل null والتحقق mv:2 يرفض المزيج
  const count = (APP_SRC.match(/\^\[0-9a-fA-F\]\{64\}\$\/\.test\(mn\)/g) || []).length;
  assert.equal(count, 2, "تحقق hex-64 في مركزي الاستقبال (onIncomingCall + onCallAnswered)");
  const incoming = extractFn("onIncomingCall");
  const answered = extractFn("onCallAnswered");
  assert.match(incoming, /\bmv\b/, "mv مفكوك في onIncomingCall");
  assert.match(answered, /\bmv\b/, "mv مفكوك في onCallAnswered");
  assert.match(incoming, /call\.mediaMv = /, "onIncomingCall يسجل إصدار الطرف");
  assert.match(answered, /call\.mediaMv = /, "onCallAnswered يسجل إصدار الطرف");
});

/* ============ السلوك: الدوال المستخرجة بحقن اعتماديات وهمية ============ */
function mkIncomingStub({ mn, mv }) {
  const call = { pc: null, role: null, peerId: 0, video: false, local: null, pendingOffer: null,
    timeout: 1, accepted: false, connected: false, remoteSASfp: null, e2eeAttempted: false,
    mediaMv: null, remoteNonce: null, mediaNonce: null, _log: null, _connectedAt: null };
  const uiCalls = [];
  const showCallUI = (...a) => uiCalls.push(a);
  const startRing = () => {};
  const clearTimeout = () => {};
  const setTimeout = () => 2;
  const fn = new Function("call", "showCallUI", "startRing", "clearTimeout", "setTimeout",
    extractFn("onIncomingCall").replace(/^function onIncomingCall\(/, "return function onIncomingCall("));
  fn(call, showCallUI, startRing, clearTimeout, setTimeout)({ from: 7, name: "x", offer: {}, video: false, sas: null, mn, mv });
  return { call, uiCalls };
}

test("onIncomingCall: nonce فاسد يُنزَّل null لا يُقبل نصًا — وmv يُسجل (≥2 أو 0 للقديم)", () => {
  const tampered = mkIncomingStub({ mn: "zz-not-hex", mv: 2 });
  assert.equal(tampered.call.mediaMv, 2, "إعلان mv:2 مسجل");
  assert.equal(tampered.call.remoteNonce, null, "nonce مشوه ⇒ null — حاجز المفاتيح يرفض المزيج");
  const legit = mkIncomingStub({ mn: HEX64, mv: 2 });
  assert.equal(legit.call.remoteNonce, HEX64, "nonce سليم hex-64 يُحفظ كما هو");
  assert.equal(legit.call.mediaMv, 2);
  const legacy = mkIncomingStub({ mn: undefined, mv: undefined });
  assert.equal(legacy.call.mediaMv, 0, "غياب mv ⇒ عميل قديم (0) — توافق موثق");
  assert.equal(legacy.call.remoteNonce, null);
});

async function runAnswered({ mn, mv }) {
  const call = { pc: { signalingState: "have-remote-offer", setRemoteDescription: async () => {} },
    role: "caller", peerId: 7, remoteSASfp: null, mediaMv: null, remoteNonce: null, timeout: 1 };
  let stopped = false;
  const deps = { clearTimeout: () => {}, stopRing: () => { stopped = true; },
    endCallLocal: () => {}, flashStatus: () => {}, t: (k) => k };
  const fn = new Function("call", "clearTimeout", "stopRing", "endCallLocal", "flashStatus", "t",
    extractFn("onCallAnswered").replace(/^async function onCallAnswered\(/, "return async function onCallAnswered("));
  await fn(call, deps.clearTimeout, deps.stopRing, deps.endCallLocal, deps.flashStatus, deps.t)({ from: 7, answer: {}, sas: null, mn, mv });
  return { call, stopped };
}

test("onCallAnswered: التحقق الصارم نفسه على الإجابة — فاسد ⇒ null وسليم ⇒ حفظ", async () => {
  const bad = await runAnswered({ mn: "short", mv: 2 });
  assert.equal(bad.call.mediaMv, 2);
  assert.equal(bad.call.remoteNonce, null, "nonce فاسد في الإجابة ⇒ null");
  const good = await runAnswered({ mn: HEX64, mv: 2 });
  assert.equal(good.call.remoteNonce, HEX64);
  assert.equal(good.call.mediaMv, 2);
  const legacy = await runAnswered({ mn: undefined, mv: undefined });
  assert.equal(legacy.call.mediaMv, 0, "إجابة بلا mv ⇒ قديم");
});

/* attachMediaE2EE: وعد المفاتيح — الحاجز يرمي على المزيج المستحيل ويُنهي المكالمة،
   والقديم (mv:0) يحسم فورًا بلا انتظار، والمتصل ينتظر الإشارة لا مؤقّتًا أعمى */
async function runAttach(callStub, { deriveKeys }) {
  const captured = { keysPromise: null, endCalls: 0, flashes: [] };
  const YijMediaStub = {
    supported: () => true,
    deriveSAS: async () => ({ code: "123456", fp: "FP" }),
    deriveKeys,
    createMediaE2EE: ({ role, keys }) => { captured.keysPromise = keys; return { role }; },
    attach: () => 2,
  };
  const state = { convs: [{ type: "dm", peerId: 7, peerPublicKey: "PK" }], myKeys: { privateKey: "SK" } };
  const YijCryptoStub = { deriveSharedBits: async () => "RAWSHARED" };
  const fn = new Function("state", "call", "YijMedia", "YijCrypto", "mediaE2EE", "mediaSAS", "flashStatus", "endCall",
    extractFn("attachMediaE2EE").replace(/^async function attachMediaE2EE\(/, "return async function attachMediaE2EE("));
  const inner = fn(state, callStub, YijMediaStub, YijCryptoStub, null, null,
    (m) => captured.flashes.push(m), () => { captured.endCalls += 1; });
  await inner({}); // pc وهمي — supported/attach وهميان فلا يلمسان عنصرًا حقيقيًا
  await new Promise((r) => setTimeout(r, 5));
  return captured;
}

test("attachMediaE2EE: mv:2 بلا nonce صالح ⇒ الوعد يرفع ويُنهي المكالمة — لا خفض صامت", async () => {
  const callStub = { peerId: 7, role: "caller", mediaNonce: HEX64, remoteNonce: null, mediaMv: 2, e2eeAttempted: false };
  const captured = await runAttach(callStub, {
    deriveKeys: async (raw, o) => ({ perCallKeys: !!(o.callerNonce && o.calleeNonce), a2b: {}, b2a: {} }),
  });
  assert.ok(captured.keysPromise, "وعد المفاتيح أُنشئ وربط");
  await assert.rejects(() => captured.keysPromise, /رفض الخفض الصامت/, "المزيج المستحيل (mv:2 بلا nonce) يرمي");
  assert.equal(captured.endCalls, 1, "المكالمة أُنهيت بلطف — الفشل مرئي لا صامت");
});

test("attachMediaE2EE: عميل قديم (mv:0) يحسم فورًا على v1 — بلا انتظار ولا رَمي", async () => {
  const callStub = { peerId: 7, role: "caller", mediaNonce: HEX64, remoteNonce: null, mediaMv: 0, e2eeAttempted: false };
  let seenOpts = null;
  const captured = await runAttach(callStub, {
    deriveKeys: async (raw, o) => { seenOpts = o; return { perCallKeys: !!(o.callerNonce && o.calleeNonce), a2b: {}, b2a: {} }; },
  });
  const keys = await captured.keysPromise;
  assert.equal(keys.perCallKeys, false, "قرين قديم بلا nonce ⇒ v1 معلنًا");
  assert.equal(seenOpts.calleeNonce, null, "nonce القرين الغائب يمر null (غياب مشروع)");
  assert.equal(captured.endCalls, 0, "لا إنهاء — التوافق القديم المشروع يعمل");
});

test("attachMediaE2EE: المتصل ينتظر إشارة الطرف فعلًا — وصولها متأخر يحسم مفاتيح لكل مكالمة", async () => {
  const callStub = { peerId: 7, role: "caller", mediaNonce: HEX64, remoteNonce: null, mediaMv: null, e2eeAttempted: false };
  const captured = await runAttach(callStub, {
    deriveKeys: async (raw, o) => ({ perCallKeys: !!(o.callerNonce && o.calleeNonce), a2b: {}, b2a: {} }),
  });
  // الإجابة تصل بعد 150 مللي (رنين واقعي قصير) — كانت حلقة 6 ثوانٍ؟ لا: الانتظار على الإشارة
  setTimeout(() => { callStub.mediaMv = 2; callStub.remoteNonce = HEX64; }, 150);
  const keys = await captured.keysPromise;
  assert.equal(keys.perCallKeys, true, "وصول الإشارة بعد الانتظار ⇒ مفاتيح لكل مكالمة على الجانبين");
  assert.equal(captured.endCalls, 0);
});
