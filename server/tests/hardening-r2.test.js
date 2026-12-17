"use strict";
/* ============================================================
   جولة المراجعة والتحصين 2026-12 — اختبارات ما بعد الإصلاح
   ث1 تدقق أنواع الحمولة السلكية قبل قاعدة البيانات (RV-ع1/ع2)
   ث2 حارس 2FA لكل حساب — 5 محاولات فاشلة ثم تبريد 10 دقائق (R2-ث3)
   ث3 TTL مفاتيح الرتشة المتخطاة 72 ساعة + إزاحة بالأقدم الطابعًا (R1-ث4/ث8)
   ث4 سياسة عبارة قاعدة البيانات ≥ 8 أحرف (R1-ث7)
   ث5 ترويسات العزل الجديدة Permissions-Policy/COOP (R2-ث8)
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");

// shim localStorage (Map-backed) قبل تحميل الرتشة — الوحدة تخزن محليًا فقط
if (typeof globalThis.localStorage === "undefined" || !globalThis.localStorage) {
  const store = new Map();
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
    key: (i) => [...store.keys()][i] ?? null,
    get length() { return store.size; },
  };
}

const S = require("../security.js");
const MfaGuard = require("../mfa-guard.js");
const ENC = require("../db-encryption.js");
const R = require("../../app/ratchet.js");

describe("ث1: validMessageWire — حمولة رسالة سليمة الأنواع فقط تعبر", () => {
  const good = { conversationId: 1, ciphertext: "YWJj", iv: "aXY=", type: "text" };
  test("الحمولة النموذجية تمر بأنواعها الصريحة", () => {
    assert.equal(S.validMessageWire(good), true);
    assert.equal(S.validMessageWire({ ...good, type: "voice" }), true);
    assert.equal(S.validMessageWire({ ...good, type: "file" }), true);
    assert.equal(S.validMessageWire({ ...good, tk: "abcDEF123-_Z" }), true);
    assert.equal(S.validMessageWire({ ...good, type: undefined }), true); // الافتراضي text
  });
  test("كائن/رقم/نوع غريب أو حمولة فارغة تُرفض — كانت تُسقط الخادم كله", () => {
    assert.equal(S.validMessageWire({ ...good, ciphertext: { evil: 1 } }), false);
    assert.equal(S.validMessageWire({ ...good, ciphertext: "" }), false);
    assert.equal(S.validMessageWire({ ...good, iv: 42 }), false);
    assert.equal(S.validMessageWire({ ...good, type: { o: 1 } }), false);
    assert.equal(S.validMessageWire({ ...good, type: "sticker" }), false);
    assert.equal(S.validMessageWire(null), false);
    assert.equal(S.validMessageWire("text"), false);
    assert.equal(S.validMessageWire([good]), false);
    assert.equal(S.validMessageWire(undefined), false);
  });
  test("سقف الحمولة 600KB قبل حد الإطار 1MB", () => {
    assert.equal(S.validMessageWire({ ...good, ciphertext: "a".repeat(600001) }), false);
    assert.equal(S.validMessageWire({ ...good, ciphertext: "a".repeat(60000) }), true);
  });
  test("tk طويل أو غير نصي يُرفض", () => {
    assert.equal(S.validMessageWire({ ...good, tk: "x".repeat(65) }), false);
    assert.equal(S.validMessageWire({ ...good, tk: 123 }), false);
  });
  test("attachmentId: hex-32 حصرًا — كائن JSON كان يرمي TypeError داخل node:sqlite", () => {
    assert.equal(S.validMessageWire({ ...good, attachmentId: "a".repeat(32) }), true);
    assert.equal(S.validMessageWire({ ...good, attachmentId: undefined }), true); // غياب = بلا مرفق
    assert.equal(S.validMessageWire({ ...good, attachmentId: null }), true);
    assert.equal(S.validMessageWire({ ...good, attachmentId: { evil: 1 } }), false);
    assert.equal(S.validMessageWire({ ...good, attachmentId: 42 }), false);
    assert.equal(S.validMessageWire({ ...good, attachmentId: "XYZ-_not-hex" }), false);
    assert.equal(S.validMessageWire({ ...good, attachmentId: "a".repeat(31) }), false);
  });
});

describe("ث2: حارس 2FA لكل حساب (OWASP)", () => {
  test("خمس محاولات فاشلة ثم منع حتى التبريد ثم فتح", () => {
    MfaGuard.reset("u1");
    for (let i = 0; i < MfaGuard.MFA_MAX_ATTEMPTS - 1; i++) {
      assert.equal(MfaGuard.allowed("u1", 1000 + i), true);
      MfaGuard.recordFail("u1", 1000 + i);
    }
    assert.equal(MfaGuard.allowed("u1", 1004), true); // الرابعة ما تز مسموحة
    MfaGuard.recordFail("u1", 1004); // الخامسة تُغلِق
    assert.equal(MfaGuard.allowed("u1", 1005), false);
    assert.ok(MfaGuard.blockedFor("u1", 1005) > 0);
    assert.equal(MfaGuard.blockedFor("u1", 1004 + MfaGuard.MFA_COOLDOWN_MS), 0);
    assert.equal(MfaGuard.allowed("u1", 1004 + MfaGuard.MFA_COOLDOWN_MS), true);
  });
  test("النجاح يصفّر — والحسابات مستقلة بلا تسريب", () => {
    MfaGuard.reset("u2"); MfaGuard.reset("u3");
    MfaGuard.recordFail("u2", 2000);
    MfaGuard.recordFail("u2", 2001);
    MfaGuard.reset("u2");
    assert.equal(MfaGuard.allowed("u2", 2002), true);
    MfaGuard.recordFail("u3", 2002);
    assert.equal(MfaGuard.allowed("u2", 2003), true); // فشل u3 لم يمس u2
    MfaGuard.clearExpired(5000);
  });
});

describe("ث3: TTL مفاتيح الرتشة المتخطاة (Signal §8.4)", () => {
  test("حالة بمفاتيح متخطاة قديمة تُكنس، والحديثة تبقى", () => {
    const now = Date.now();
    const st = {
      v: 1, RK: "cg==", DHs: { pub: "aGk=", priv: "aGk=" }, DHr: "cGVlcg==",
      CKs: null, CKr: "Y2s=", Ns: 0, Nr: 3, PN: 0,
      MKSKIPPED: { "cGVlcg==": { 0: "bWs=", 1: "bWs=", 2: "bWs=" } },
      MKTS: { "cGVlcg==": { 0: 1, 1: now - 73000, 2: now } }, // 0 قديم جدًا (أكثر من 72 ساعة)
      used: now,
    };
    const dropped = R._purgeExpiredSkipped(st, now);
    assert.equal(dropped, 1);
    assert.equal(st.MKSKIPPED["cGVlcg=="][0], undefined);
    assert.equal(st.MKSKIPPED["cGVlcg=="][1], "bWs=");
    assert.equal(st.MKSKIPPED["cGVlcg=="][2], "bWs=");
    assert.equal(st.MKTS["cGVlcg=="][0], undefined);
  });
  test("حالة قديمة بلا MKTS (توافق v1) تُحمَّل بلا كسر ولا حكم على ما بلا طابع", async () => {
    const legacy = {
      v: 1, RK: "cg==", DHs: { pub: "aGk=", priv: "aGk=" }, DHr: null,
      CKs: null, CKr: null, Ns: 0, Nr: 0, PN: 0,
      MKSKIPPED: { "cGVlcg==": { 5: "bWs=" } }, used: 1,
    };
    localStorage.setItem("yijeeb-dr:9:t1", JSON.stringify(legacy));
    const st = await R.loadState(9, "t1");
    assert.ok(st, "الحالة القديمة يجب أن تُحمَّل");
    assert.equal(st.MKSKIPPED["cGVlcg=="][5], "bWs=");
  });
  test("قرصة saveState/loadState كاملة مع MKTS", async () => {
    const now = Date.now();
    const st = { v: 1, RK: "cg==", DHs: { pub: "aGk=", priv: "aGk=" }, DHr: null,
      CKs: null, CKr: null, Ns: 0, Nr: 0, PN: 0, MKSKIPPED: { "aGk=": { 0: "bWs=" } },
      MKTS: { "aGk=": { 0: now } }, used: now };
    await R.saveState(10, "t2", st);
    const loaded = await R.loadState(10, "t2");
    assert.ok(loaded);
    assert.equal(loaded.MKSKIPPED["aGk="][0], "bWs=");
    assert.equal(loaded.MKTS["aGk="][0], now);
  });
  test("الثابت معلن ومطابق للتصميم (72 ساعة)", () => {
    assert.equal(R.SKIPPED_TTL_MS, 72 * 3600 * 1000);
  });
});

describe("ث4: عبارة قاعدة البيانات ≥ 8 أحرف", () => {
  test("7 أحرف تُرفض و8 تمر بالمشتق 32 بايت", () => {
    assert.throws(() => ENC.deriveKey("pass-12", ENC.newSaltB64()), /الحد الأدنى/);
    const k = ENC.deriveKey("pass-1234", ENC.newSaltB64());
    assert.equal(k.length, 32);
  });
});

describe("ث5: ترويسات العزل Permissions-Policy/COOP", () => {
  test("الوسيط securityHeaders يضبط الترويستين الجديدتين", () => {
    const headers = {};
    const res = {
      setHeader: (k, v) => { headers[String(k).toLowerCase()] = String(v); },
      getHeader: () => undefined,
      removeHeader: () => {}, // helmet يزيل ترويسات مضللة افتراضيًا
    };
    let called = false;
    S.securityHeaders({}, res, () => { called = true; });
    assert.ok(called, "الوسيط يجب أن يمرر next");
    assert.ok(headers["permissions-policy"], "Permissions-Policy مفقودة");
    assert.ok(headers["permissions-policy"].includes("camera=(self)"));
    assert.ok(headers["permissions-policy"].includes("geolocation=()"));
    assert.equal(headers["cross-origin-opener-policy"], "same-origin");
  });
});
