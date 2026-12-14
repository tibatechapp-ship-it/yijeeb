"use strict";
/* ============================================================
   اختبارات F6-ت17: قفل التطبيق بثلاثة رموز —
   الحقيقي يفتح الحساب الكامل، المخادع يفحص كوضع مستقل، المسح
   وضع ثالث محسوم؛ بصمات مملحة بفصل نطاقات الأوضاع، تأخير
   تصاعدي محفوظ، والمسح الشامل يمحو كل yijeeb* فقط.
   مخزن حقن (Map) + ساعة حقن — نمط اختبارات الخزنة ت13.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const Lock = require("../../app/applock.js");

// الوحدة مفردة بحالة module-level — كل اختبار يبدأ بمخزن وساعة جديدين
function fresh() {
  const store = Lock.memoryAdapter();
  Lock.setStorage(store);
  Lock.setClock(() => Date.now());
  return store;
}

test("التفعيل والفتح: الحقيقي → real، المخادع → decoy، المسح → wipe، والغلط → null", async () => {
  fresh();
  assert.equal((await Lock.status()).configured, false);
  await Lock.enable({ real: "1111", decoy: "2222", wipe: "3333" });
  const st = await Lock.status();
  assert.equal(st.configured, true);
  assert.equal(st.hasDecoy, true);
  assert.equal(st.hasWipe, true);
  assert.equal(await Lock.unlock("1111"), "real");
  assert.equal(await Lock.unlock("2222"), "decoy");
  assert.equal(await Lock.unlock("3333"), "wipe");
  assert.equal(await Lock.unlock("9999"), null, "رمز غريب → null بلا تمييز");
});

test("فصل النطاقات: الرمز نفسه في وضعين = بصمتان وملحان مختلفان", async () => {
  const store = fresh();
  await Lock.enable({ real: "7777", decoy: "7777" });
  const rec = await store.get(Lock.REC_KEY);
  assert.notEqual(rec.modes.real.salt, rec.modes.decoy.salt, "ملح مستقل لكل وضع");
  assert.notEqual(rec.modes.real.hash, rec.modes.decoy.hash, "فصل النطاقات بالملح يمنع إعادة استخدام البصمة");
});

test("التأخير التصاعدي: 30ث ثم 60ث ثم 5د — وتقدّم الساعة يعيد الفتح ويمحو العدّاد", async () => {
  fresh();
  let now = 1_700_000_000_000;
  Lock.setClock(() => now);
  await Lock.enable({ real: "1234" });
  // فشل 1 → حجب 30ث
  assert.equal(await Lock.unlock("0000"), null);
  let st = await Lock.status();
  assert.equal(st.failures, 1);
  assert.equal(st.nextAllowedAt, now + 30000);
  await assert.rejects(() => Lock.unlock("1234"), (e) => e.message === "locked out" && e.until === st.nextAllowedAt);
  // فشل 2 بعد انتهاء النافذة → حجب 60ث (التصاعد يعمل)
  now = st.nextAllowedAt + 1;
  assert.equal(await Lock.unlock("0001"), null);
  st = await Lock.status();
  assert.equal(st.failures, 2);
  assert.equal(st.nextAllowedAt, now + 60000);
  // فشل 3 → حجب 5 دقائق
  now = st.nextAllowedAt + 1;
  assert.equal(await Lock.unlock("0002"), null);
  st = await Lock.status();
  assert.equal(st.failures, 3);
  assert.equal(st.nextAllowedAt, now + 300000);
  // الرمز الصحيح بعد انتهاء النافذة ينجح ويصفّر العدّاد
  now = st.nextAllowedAt + 1;
  assert.equal(await Lock.unlock("1234"), "real");
  assert.equal((await Lock.status()).failures, 0);
});

test("الرمز الحقيقي فقط يزيل القفل — والمخادع يفشل ويحسب في التأخير", async () => {
  let now = 1_700_000_000_000;
  fresh();
  Lock.setClock(() => now);
  await Lock.enable({ real: "1111", decoy: "2222" });
  assert.equal(await Lock.disable("2222"), false, "الرمز المخادع لا يزيل القفل");
  assert.equal((await Lock.status()).configured, true);
  now += 31000; // خارج نافذة الحجب الناتجة عن الفشل أعلاه
  assert.equal(await Lock.disable("1111"), true);
  assert.equal((await Lock.status()).configured, false);
  await assert.rejects(() => Lock.unlock("1111"), (e) => e.message === "not configured");
});

test("الرمز الضعيف مرفوض والأوضاع القصيرة تُهمل، وإعادة التفعيل فوق القائم ترفض", async () => {
  fresh();
  await assert.rejects(() => Lock.enable({ real: "abc" }), (e) => e.message === "weak real pin");
  await Lock.enable({ real: "1234", decoy: "ab", wipe: "" });
  const st = await Lock.status();
  assert.equal(st.configured, true);
  assert.equal(st.hasDecoy, false, "المخادع القصير أُهمل لا سُجل");
  assert.equal(st.hasWipe, false);
  assert.equal(await Lock.enable({ real: "5678" }), false, "مفعّل بالفعل — يُزال أولًا");
});

test("wipeAll يمحو كل قواعد yijeeb* ومفاتيح yijeeb* فقط — بلا مساس لغيرها", async () => {
  const deleted = [];
  const dbs = { delete: (n) => deleted.push(n) };
  const ls = {
    data: { yijeeb_token: "t", yijeeb_theme: "dark", yijeebdr_x: "1", other_key: "keep" },
    get length() { return Object.keys(this.data).length; },
    key(i) { return Object.keys(this.data)[i] || null; },
    removeItem(k) { delete this.data[k]; },
  };
  const cacheDeletes = [];
  const cachesLike = { keys: async () => ["c1", "c2"], delete: async (n) => cacheDeletes.push(n) };
  assert.equal(await Lock.wipeAll({ dbs, ls, caches: cachesLike }), true);
  assert.deepEqual(deleted.sort(), [...Lock.WIPE_DBS].sort(), "القواعد الأربع (الحقيقي/الخزنة/القفل/المخادع) كلها حُذفت");
  assert.deepEqual(Object.keys(ls.data).sort(), ["other_key"], "مفاتيح yijeeb* فقط أُزيلت من localStorage");
  assert.deepEqual(cacheDeletes.sort(), ["c1", "c2"], "الكاش محو كامل");
});
