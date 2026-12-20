"use strict";
/* ============================================================
   اختبارات F5-ت13: الخزنة المشفرة المحلية — دورة كاملة، تأخير تصاعدي،
   عزل الأسماء بـ AAD، القفل/الفتح، والمسح المقصود
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const V = require("../../app/vault.js");

function freshVault() {
  // خزنة معزولة: تخزين Map جديد + ساعة قابلة للتلاعب
  const store = V.memoryAdapter();
  V.setStorage(store);
  let now = 1700000000000;
  V.setClock(() => now);
  return { store, advance: (ms) => { now += ms; }, setNow: (t) => { now = t; } };
}

describe("F5-ت13: دورة التفعيل والتخزين", () => {
  test("تفعيل + تخزين + استرجاع حرفي (عربي وكتل متشعبة)", async () => {
    freshVault();
    await V.enable("عبارة قوية 1234");
    assert.equal(V.isUnlocked(), true);
    const obj = { n: "سجل الرتشة", arr: [1, 2, 3], nested: { a: "نص عربي", b: true } };
    await V.put("dr:conv-1", obj);
    assert.deepEqual(await V.get("dr:conv-1"), obj);
  });

  test("بند غير موجود = null، والحذف يعمل", async () => {
    freshVault();
    await V.enable("pass-1234-long");
    assert.equal(await V.get("nope"), null);
    await V.put("x", { v: 1 });
    await V.remove("x");
    assert.equal(await V.get("x"), null);
  });

  test("العبارة الضعيفة تُرفض", async () => {
    freshVault();
    await assert.rejects(() => V.enable("123"), /weak/);
    await assert.rejects(() => V.enable(""), /weak/);
  });
});

describe("F5-ت13: التأخير التصاعدي عند فشل الفتح", () => {
  test("فشلان متتاليان → 30ث ثم 60ث، والفتح قبل الموعد مرفوض، والعبارة الصحيحة بعد انقضائه تفتح وتصفّر العدّاد", async () => {
    const { advance } = freshVault();
    await V.enable("correct-horse");
    V.lock();

    await assert.rejects(() => V.unlock("wrong-1"), /bad passphrase/);
    assert.equal(await V.blockedUntil(), 1700000000000 + 30000, "أول فشل = 30ث");

    advance(31000); // تجاوز نافذة أول فشل — المحاولة الثانية تُحسم وتُصعّد
    await assert.rejects(() => V.unlock("wrong-2"), /bad passphrase/);
    assert.equal(await V.blockedUntil(), 1700000000000 + 31000 + 60000, "ثاني فشل = 60ث");

    // قبل انقضاء المدة: رفض فوري حتى لو كانت العبارة صحيحة
    advance(1000);
    await assert.rejects(() => V.unlock("correct-horse"), /locked out/);

    advance(61000);
    await V.unlock("correct-horse");
    assert.equal(V.isUnlocked(), true);
    assert.equal(await V.blockedUntil(), 0, "النجاح يصفّر الحجب");

    // والبنود القديمة تُقرأ بعد إعادة الفتح
    await V.put("k", { ok: 1 });
    V.lock();
    await assert.rejects(() => V.get("k"), /vault locked/);
    await V.unlock("correct-horse");
    assert.deepEqual(await V.get("k"), { ok: 1 });
  });

  test("التأخير محفوظ في التخزين — يصمد إعادة تهيئة الوحدة (إعادة تحميل الصفحة)", async () => {
    const { store, advance } = freshVault();
    await V.enable("pw-12345-long");
    V.lock();
    await assert.rejects(() => V.unlock("bad"), /bad passphrase/);
    const meta1 = await store.get(V.META_KEY);
    assert.equal(meta1.failures, 1);
    assert.ok(meta1.nextAllowedAt > 0);
    advance(31000);
    // محاكاة إعادة تحميل: نفس المخزن، حالة الذاكرة فارغة أصلاً بعد lock
    const meta2 = await store.get(V.META_KEY);
    assert.equal(meta2.failures, 1, "العدّاد محفوظ");
  });
});

describe("F5-ت13: عزل البنود بـ AAD والقفل والمسح", () => {
  test("نسخ سجل بند تحت اسم آخر = رفض (لا تبديل أسماء)", async () => {
    const { store } = freshVault();
    await V.enable("pw-1234-long");
    await V.put("a", { secret: "v" });
    const rec = await store.get(V.ITEM_PREFIX + "a");
    await store.put(V.ITEM_PREFIX + "b", rec); // تبديل يدوي
    await assert.rejects(() => V.get("b"), /Unsupported operation|decrypt|Secure context|failed/);
  });

  test("lock يمنع القراءة والكتابة، والفتح من جديد يعيد الوصول", async () => {
    freshVault();
    await V.enable("pw-9999-long");
    await V.put("n", { v: 7 });
    V.lock();
    assert.equal(V.isUnlocked(), false);
    await assert.rejects(() => V.put("m", {}), /vault locked/);
    await assert.rejects(() => V.get("n"), /vault locked/);
    await V.unlock("pw-9999-long");
    assert.deepEqual(await V.get("n"), { v: 7 });
  });

  test("destroy يمحو كل شيء ولا استرداد بعده (سلوك مقصود)", async () => {
    freshVault();
    await V.enable("pw-8888-long");
    await V.put("s", { d: 1 });
    await V.destroy();
    assert.equal(await V.isConfigured(), false);
    await V.enable("pw-8888-long"); // خزنة جديدة بلا بنود قديمة
    assert.equal(await V.get("s"), null);
  });

  test("مفاتيح الخزنة مستقلة بين مخازنين (عزل مُهايئ التخزين)", async () => {
    freshVault();
    await V.enable("pw-aaaa-long");
    await V.put("item", { who: "first" });
    const other = V.memoryAdapter();
    V.setStorage(other);
    assert.equal(await V.isConfigured(), false, "خزنة أخرى = غير مهيأة");
    await V.enable("pw-bbbb-long");
    await V.put("item", { who: "second" });
    assert.deepEqual(await V.get("item"), { who: "second" });
  });
});

/* ============ درس المراجعة 2026-12-16: الخزنة افتراضيًا (مفتاح جهاز) ============ */
describe("الخزنة الافتراضية بمفتاح الجهاز (جولة 2026-12-16)", () => {
  function fresh() {
    // اختبارات التأخير التصاعدي أعلاه حقنت ساعةً مزيفة ولم تُعدها — كل اختبار هنا يستعيد الساعة الحقيقية
    V.setClock(() => Date.now());
    const store = V.memoryAdapter();
    V.setStorage(store);
    const dev = (() => { const m = new Map(); return {
      async get() { return m.get("dk") || null; }, async put(k) { m.set("dk", k); }, async clear() { m.clear(); },
    }; })();
    V.setDeviceKeyStore(dev);
    return store;
  }

  test("enableDevice: تفعيل بلا عبارة — بنود تعمل — تفعيل ثانٍ مرفوض (حارس H1)", async () => {
    fresh();
    assert.equal(await V.enableDevice(), true);
    assert.equal(await V.isConfigured(), true);
    assert.equal(await V.mode(), "device");
    await V.put("ratchet-1", { dh: "x", n: 3 });
    assert.deepEqual(await V.get("ratchet-1"), { dh: "x", n: 3 });
    assert.equal(await V.enableDevice(), false, "لا تفعيل ثانٍ أبدًا");
    assert.equal(await V.enable("pw-1234-long"), false, "ولا تفعيل بعبارة فوق الجهاز");
  });

  test("الفتح الصامت: lock ثم unlockDevice يعيد البنود — والعبارة مرفوضة في نمط الجهاز", async () => {
    fresh();
    await V.enableDevice();
    await V.put("ratchet-2", { session: "abc" });
    V.lock();
    await assert.rejects(() => V.unlock("any-pass"), /device mode/, "نمط الجهاز لا يُفتح بعبارة");
    assert.equal(await V.unlockDevice(), true, "الفتح الصامت بمفتاح الجهاز");
    assert.deepEqual(await V.get("ratchet-2"), { session: "abc" });
  });

  test("الترقية لعبارة: lock ثم unlock بالعبارة يعمل وunlockDevice يرفض — والبنود سليمة", async () => {
    fresh();
    await V.enableDevice();
    await V.put("ratchet-3", { keep: true });
    assert.equal(await V.upgradeToPassphrase("strong-pass-1"), true);
    assert.equal(await V.mode(), "passphrase");
    V.lock();
    await assert.rejects(() => V.unlockDevice(), /not device mode/, "بعد الترقية لا فتح صامت");
    assert.equal(await V.unlock("strong-pass-1"), true);
    assert.deepEqual(await V.get("ratchet-3"), { keep: true }, "البنود نجت من الترقية");
  });

  test("ترقية بلا فتح مرفوضة، وعبارة ضعيفة مرفوضة، وفتح جهاز فاشل يفعّل التأخير", async () => {
    fresh();
    await V.enableDevice();
    V.lock();
    await assert.rejects(() => V.upgradeToPassphrase("pw"), /vault locked/, "الترقية تتطلب فتحًا");
    assert.equal(await V.unlockDevice(), true);
    await assert.rejects(() => V.upgradeToPassphrase("abc"), /weak passphrase/);
    // فقدان مقبض مفتاح الجهاز (مسح IDB) → فشل فتح + تأخير تصاعدي محفوظ
    V.setDeviceKeyStore((() => { const m = new Map(); return {
      async get() { return null; }, async put(k) { m.set("dk", k); }, async clear() { m.clear(); },
    }; })());
    V.lock();
    await assert.rejects(() => V.unlockDevice(), /device unlock failed/);
    const blocked = await V.blockedUntil();
    assert.ok(blocked > Date.now(), "الفشل يفعّل التأخير التصاعدي");
  });
});
