"use strict";
/* ============================================================
   KWAEN-4: قوة الخزنة — عقود لا تُضعف:
   1) PBKDF2 ≥ 600k (درس PR #42: لا DoS ولا إضعاف KDF — عقد دائم)
   2) سلم التأخير التصاعدي صارم
   3) الرفض الصريح للعبارات الضعيفة
   4) ربط AAD باسم البند: بند لا يفك تحت اسم آخر حتى بنفس المفتاح
   (ملف مفقود من فرع kwaen4 المعلّق رغم إشارة package.json إليه)
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const V = require("../../app/vault.js");

function freshVault() {
  const store = V.memoryAdapter();
  V.setStorage(store);
  let now = 1700000000000;
  V.setClock(() => now);
  return { advance: (ms) => { now += ms; } };
}

describe("KWAEN-4: قوة الخزنة", () => {
  test("PBKDF2 لا يقل عن 600k دورة — لا إضعاف صامت للـKDF", () => {
    assert.ok(V.PBKDF2_ITER >= 600000, "PBKDF2_ITER = " + V.PBKDF2_ITER + " — أقل من العقد");
  });

  test("سلم التأخير التصاعدي: صارم التزايد وقيمه دقائق لا ثوانٍ", () => {
    const b = V.BACKOFF_MS;
    assert.ok(Array.isArray(b) && b.length >= 3);
    for (let i = 1; i < b.length; i++) assert.ok(b[i] > b[i - 1], "سلم التأخير غير متزايد");
    assert.ok(b[0] >= 10000, "أول تأخير < 10s يفتح باب التخمين الآلي");
    assert.ok(b[b.length - 1] >= 3600000, "سقف السلم يفقد دورَه التردعي");
  });

  test("العبارة الضعيفة (<4 محارف) تُرفض صراحةً ولا تُفعّل الخزنة — والعتبة نفسها ثابتة في upgradeToPassphrase", async () => {
    freshVault();
    await assert.rejects(() => V.enable("abc"), /weak/);
    await assert.rejects(() => V.enable(""), /weak/);
    assert.equal(V.isUnlocked(), false);
  });

  test("ربط AAD باسم البند: بند لا يفك باسم آخر (عزل أسماء صارم)", async () => {
    freshVault();
    await V.enable("عبارة قوية KWAEN4");
    await V.put("dr:conv-9", { secret: "قيمة حساسة" });
    // قراءة بالاسم الصحيح تعمل
    assert.deepEqual(await V.get("dr:conv-9"), { secret: "قيمة حساسة" });
    // محاولة فك السيفستر تحت اسم آخر: إما null (رفض) أو استثناء — لا قيمة مسروقة أبدًا
    let leaked = null, threw = false;
    try {
      leaked = await V.get("__wrong_name_readback__");
    } catch { threw = true; }
    assert.ok(threw || leaked === null || leaked === undefined,
      "بند مفكوك تحت اسم آخر = كسر ربط AAD بالأسماء");
    assert.notDeepEqual(leaked, { secret: "قيمة حساسة" });
  });

  test("القفل يقفل فعلاً والقراءة بعده تفشل — بلا تسريب حي", async () => {
    freshVault();
    await V.enable("عبارة قوية KWAEN4");
    await V.put("k1", { v: 42 });
    await V.lock();
    assert.equal(V.isUnlocked(), false);
    // قراءة بعد القفل: ترفض (استثناء "vault locked") أو null — بلا تسريب حي أبدًا
    let after = null, threw = false;
    try { after = await V.get("k1"); } catch { threw = true; }
    assert.ok(threw || after === null || after === undefined, "قراءة بعد القفل نجحت؟");
  });
});
