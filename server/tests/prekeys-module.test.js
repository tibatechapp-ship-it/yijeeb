"use strict";
/* ============================================================
   اختبارات وحدة app/prekeys.js — ADR-010 م2 (الحزمة 8: النصف الأول)
   تشفير حقيقي (WebCrypto في node 24): توليد المفاتيح، توقيع SPK،
   أغلفة الأجهزة wrap/unwrap، وأولوية الخزنة على التخزين النصي.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const YijCrypto = require("../../app/crypto.js");
globalThis.YijCrypto = YijCrypto;
const YijPrekeys = require("../../app/prekeys.js");

// محاكاة localStorage (متصفحي) وYijVault (قابل للفتح/القفل لفحص الأولوية)
const ls = new Map();
globalThis.localStorage = {
  getItem: (k) => (ls.has(k) ? ls.get(k) : null),
  setItem: (k, v) => ls.set(k, String(v)),
  removeItem: (k) => ls.delete(k),
};
let vaultOn = false;
const vaultData = new Map();
globalThis.YijVault = {
  isUnlocked: () => vaultOn,
  get: async (k) => (vaultData.has(k) ? vaultData.get(k) : null),
  put: async (k, v) => { vaultData.set(k, v); },
  remove: async (k) => { vaultData.delete(k); },
};

async function freshState() {
  return { myKeys: await YijCrypto.genKeypair(), user: { id: 1, username: "u" }, ownDevKeys: [] };
}

function makeDeps(state, handlers = {}) {
  const calls = [];
  const api = async (p, opts = {}) => {
    calls.push({ p, opts: opts || {} });
    if (p.startsWith("/api/prekeys/bundle?self=1")) return handlers.bundle !== undefined ? handlers.bundle : null;
    if (p.startsWith("/api/auth/devices")) return { devices: handlers.devices || [] };
    if (p.startsWith("/api/prekeys/priv-wrap")) return handlers.privWrap !== undefined ? handlers.privWrap : null;
    if (p.startsWith("/api/prekeys/bundle?pk=")) return handlers.peerBundle !== undefined ? handlers.peerBundle : null;
    return {};
  };
  return {
    calls,
    deps: { state, api, ensureDeviceKeypair: handlers.ensureDeviceKeypair || (async () => handlers.devKp || null) },
  };
}

function postPrekeys(calls) {
  const c = calls.find((x) => x.p === "/api/prekeys" && (x.opts.method || "GET") === "POST");
  return c ? JSON.parse(c.opts.body) : null;
}

test("بلا خزنة: التخزين النصي بقاعدة yijeeb-dr-pk بJSON قابل للقراءة", async () => {
  vaultOn = false;
  await YijPrekeys.prekeyStorePut("spk:k1", { priv: "p", spki: "s" });
  assert.equal(ls.get("yijeeb-dr-pk:spk:k1"), JSON.stringify({ priv: "p", spki: "s" }));
  assert.deepEqual(await YijPrekeys.prekeyStoreGet("spk:k1"), { priv: "p", spki: "s" });
  await YijPrekeys.prekeyStoreDel("spk:k1");
  assert.equal(await YijPrekeys.prekeyStoreGet("spk:k1"), null);
});

test("الخزنة المفتوحة أولوية: الكتابة إليها والقراءة منها والسقوط للنصي عند الغياب", async () => {
  vaultOn = true;
  await YijPrekeys.prekeyStorePut("opk:a", { priv: "v1" });
  assert.ok(vaultData.has("pkitem:opk:a"), "الكتابة ذهبت للخزنة");
  assert.ok(!ls.has("yijeeb-dr-pk:opk:a"), "لا تكرار في النصي عند نجاح الخزنة");
  ls.set("yijeeb-dr-pk:opk:b", JSON.stringify({ priv: "ls1" }));
  assert.deepEqual(await YijPrekeys.prekeyStoreGet("opk:b"), { priv: "ls1" }, "الغياب في الخزنة يسقط للنصي");
  await YijPrekeys.prekeyStoreDel("opk:a");
  assert.equal(await YijPrekeys.prekeyStoreGet("opk:a"), null);
  vaultOn = false;
});

test("storeGet/storeSet بنفس عقد الوعاء الموحد (ADR-007) + قاعدة rk على main (CR-007)", async () => {
  vaultOn = true;
  await YijPrekeys.storeSet("yijeeb-dr-rk:9", [{ n: 1 }]);
  assert.deepEqual(await YijPrekeys.storeGet("yijeeb-dr-rk:9"), [{ n: 1 }], "الخزنة المفتوحة تكتب rk وتقرأه");
  vaultOn = false;
  await YijPrekeys.storeSet("yijeeb-dr-rk:9", [{ n: 2 }]);
  assert.equal(await YijPrekeys.storeGet("yijeeb-dr-rk:9"), null,
    "عقد main CR-007/P1-4: rk لا يُكتب نصًا خارج الخزنة — خزنة مقفلة = فقدان إعادة فك التاريخ فقط (المقايضة الموثقة)");
  assert.ok(!ls.has("yijeeb-dr-rk:9"), "لا كتابة نصية لسجل الاستلام إطلاقًا");
  // سجل المرسل mk يبقى يكتب نصيًا عند خزنة مقفلة (صدى المرسل حي — عقد main الموثق)
  await YijPrekeys.storeSet("yijeeb-dr-mk:c1", [{ m: 1 }]);
  assert.deepEqual(await YijPrekeys.storeGet("yijeeb-dr-mk:c1"), [{ m: 1 }], "mk يسقط للنصي عند خزنة مقفلة");
});

test("مفتاح التوقيع يُنشأ مرة ويبقى مستقرًا عبر النداءات", async () => {
  ls.clear();
  const state = await freshState();
  const { deps } = makeDeps(state);
  YijPrekeys.init(deps);
  const k1 = await YijPrekeys.ensureSigningKeypair();
  const k2 = await YijPrekeys.ensureSigningKeypair();
  assert.equal(k1.pub, k2.pub, "المفتاح ذاته يُعاد — لا توليد ثانٍ");
  const stored = await YijPrekeys.prekeyStoreGet("sgkey");
  assert.equal(stored.pub, k1.pub, "محفوظ محليًا ليبقى عبر الجلسات");
});

test("bundle مكتمل (spk_kid + opks≥15): بلا أي رفع", async () => {
  ls.clear();
  const state = await freshState();
  const { calls, deps } = makeDeps(state, { bundle: { spk_kid: "k1", unused_opks: 20 } });
  YijPrekeys.init(deps);
  await YijPrekeys.ensureSignedPreKeys();
  assert.equal(postPrekeys(calls), null, "لا حاجة لرفع — الذخيرة كاملة");
});

test("نقص OPK: رفع 20 OPK بلا SPK مع أغلفة حقيقية لكل جهاز نشط وتخزين محلي", async () => {
  ls.clear();
  const state = await freshState();
  const devKp = await YijCrypto.genKeypair();
  const { calls, deps } = makeDeps(state, {
    bundle: { spk_kid: "k1", unused_opks: 5 },
    devices: [{ id: 7, device_public_key: devKp.publicKey, current: false }],
  });
  YijPrekeys.init(deps);
  await YijPrekeys.ensureSignedPreKeys();
  const body = postPrekeys(calls);
  assert.ok(body, "تم الرفع");
  assert.equal(body.spk, null, "SPK موجودة لدى الخادم فلا ترفع ثانية");
  assert.equal(body.opks.length, 20, "الذخيرة تعاد إلى 20");
  assert.equal(body.wraps.length, 20, "كل خصوصية لُفّت للجهاز النشط");
  const opened = JSON.parse(await YijCrypto.unwrapFromDevice(
    { wrapped_key: body.wraps[0].payload, iv: body.wraps[0].iv, sender_public_key: body.wraps[0].sender_pk },
    devKp.privateKey
  ));
  assert.equal(opened.kind, "opk", "الغلاف يُفتح تشفيريًا بمفتاح الجهاز");
  const opkKid = body.opks[0].kid;
  const local = await YijPrekeys.prekeyStoreGet("opk:" + opkKid);
  assert.ok(local && local.priv, "الخصوصية خُزنت محليًا قبل الرفع");
  assert.ok(state.ownDevKeys.length === 1 && state.ownDevKeys[0].id === 7, "كاش أجهزة المالك اُملأ");
});

test("لا bundle إطلاقًا: SPK موقعة + 20 OPK والتوقيع يتحقق تشفيريًا", async () => {
  ls.clear();
  const state = await freshState();
  const { calls, deps } = makeDeps(state, { bundle: null });
  YijPrekeys.init(deps);
  await YijPrekeys.ensureSignedPreKeys();
  const body = postPrekeys(calls);
  assert.ok(body && body.spk, "الحساب بلا مفاتيح — SPK ترفع");
  assert.equal(body.opks.length, 20);
  assert.equal(body.signing_pubkey.length > 0, true);
  const sg = await YijPrekeys.ensureSigningKeypair();
  assert.equal(
    await YijCrypto.verifyEcdsaRaw(sg.pub, body.spk.sig, YijCrypto.unb64(body.spk.spki)),
    true,
    "توقيع SPK بمفتاح الحساب يُتحقق منه فعليًا (ADR-006)"
  );
});

test("fetchPeerBundle: ترميز pk في المسار وnull عند exists:false", async () => {
  const state = await freshState();
  const peerPk = (await YijCrypto.genKeypair()).publicKey;
  const { calls, deps } = makeDeps(state, { peerBundle: { exists: false } });
  YijPrekeys.init(deps);
  assert.equal(await YijPrekeys.fetchPeerBundle(peerPk), null);
  assert.ok(calls[0].p.includes("/api/prekeys/bundle?pk=" + encodeURIComponent(peerPk)), "pk مُرمّز في المسار");
  const { deps: deps2 } = makeDeps(state, { peerBundle: { exists: true, spk: { kid: "s1" }, signing_pubkey: "x" } });
  YijPrekeys.init(deps2);
  const b = await YijPrekeys.fetchPeerBundle(peerPk);
  assert.ok(b && b.spk, "bundle سليم يُمرر كما هو");
});

test("obtainPrekeyPriv: غياب محلي → جلب الغلاف وفتحه بمفتاح الجهاز وتخزينه", async () => {
  ls.clear();
  const state = await freshState();
  const devKp = await YijCrypto.genKeypair();
  const sender = await YijCrypto.genKeypair(); // جهاز آخر للمالك لفّ الخصوصية
  const rec = { priv: "SECRET-PRIV", spki: "SPKI-VAL" };
  const w = await YijCrypto.wrapForDevice(sender.privateKey, sender.publicKey, devKp.publicKey, JSON.stringify(rec));
  const { calls, deps } = makeDeps(state, {
    devKp,
    privWrap: { payload: w.wrapped_key, iv: w.iv, sender_pk: sender.publicKey },
  });
  YijPrekeys.init(deps);
  const got = await YijPrekeys.obtainPrekeyPriv("spk", "k9");
  assert.deepEqual(got, rec, "الخصوصية فُتحت من الغلاف");
  assert.ok(calls.some((c) => c.p === "/api/prekeys/priv-wrap?pid=spk%3Ak9"), "pid مُرمّز في المسار");
  assert.deepEqual(await YijPrekeys.prekeyStoreGet("spk:k9"), rec, "خُزنت محليًا للاستدعاءات القادمة");
  const calls2 = [];
  const { deps: deps2 } = makeDeps(state, { devKp, privWrap: { payload: w.wrapped_key, iv: w.iv, sender_pk: sender.publicKey } });
  deps2.api = async (p, o) => { calls2.push(p); return { payload: w.wrapped_key, iv: w.iv, sender_pk: sender.publicKey }; };
  YijPrekeys.init(deps2);
  await YijPrekeys.obtainPrekeyPriv("spk", "k9");
  assert.equal(calls2.length, 0, "النداء الثاني من المحلي — بلا شبكة");
});

test("obtainPrekeyPriv: غلاف فاسد أو بلا جهاز → null بلا رمي", async () => {
  const state = await freshState();
  const { deps } = makeDeps(state, { devKp: await YijCrypto.genKeypair(), privWrap: { payload: "garbage", iv: "x", sender_pk: "y" } });
  YijPrekeys.init(deps);
  assert.equal(await YijPrekeys.obtainPrekeyPriv("opk", "zz"), null);
  const { deps: deps2 } = makeDeps(state, { ensureDeviceKeypair: async () => null, privWrap: { payload: "p", iv: "i", sender_pk: "s" } });
  YijPrekeys.init(deps2);
  assert.equal(await YijPrekeys.obtainPrekeyPriv("opk", "zz"), null, "بلا مفتاح جهاز — خروج null لا استثناء");
});

test("ensureSignedPreKeys بلا myKeys أو user: خروج صامت بلا أي شبكة", async () => {
  ls.clear();
  const { calls, deps } = makeDeps({ myKeys: null, user: null, ownDevKeys: [] }, { bundle: null });
  YijPrekeys.init(deps);
  await YijPrekeys.ensureSignedPreKeys();
  assert.equal(calls.length, 0, "لا حالة هوية — لا عمل");
});
