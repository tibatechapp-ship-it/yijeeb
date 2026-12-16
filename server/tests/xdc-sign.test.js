"use strict";
/* ============================================================
   M4.3 — سجل التطبيقات المصغرة الموقّع: توقيع ECDSA P-256 + تحقق
   قبل التشغيل + أذونات معلنة حصرًا.
   - توقيع مدخل (هوية + بصمة مصدر + أذونات مرتبة) بمفتاح البناء.
   - التحقق: المصدر الحالي يخالف الموقّع → رفض؛ عبث بالأذونات → رفض؛
     توقيع بمفتاح غريب → رفض؛ التوقيع الصحيح → أذونات ظاهرة.
   - الأذونات المسموحة حصرًا — إذن غير معلوم يرفض التسجيل أصلًا.
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const X = require("../../app/xdc-sign.js");

const APP_SRC = "// تطبيق استفتاء مصغر — مصدر ثابت للتوقيع\nwindow.poll = () => 42;";

describe("M4.3 — سجل webxdc الموقّع", () => {
  test("توقيع → تحقق → أذونات ظاهرة — والمصدر الحالي يطابق الموقّع", async () => {
    const kp = await X.genRegistryKeypair();
    const srcHash = await X.sha256B64(APP_SRC);
    const entry = await X.signEntry(kp.priv, {
      id: "poll", srcHash, permissions: ["storage", "host-postMessage", "no-network"],
    });
    assert.ok(entry.sig && entry.sig.length > 40, "توقيع موجود");
    const v = await X.verifyEntry(kp.pub, entry, APP_SRC);
    assert.equal(v.ok, true);
    assert.deepEqual(v.permissions.sort(), ["host-postMessage", "no-network", "storage"]);
  });

  test("العبث يُرفض: مصدر مغاير، أذونات مزورة، توقيع بمفتاح غريب، إذن غير معلوم", async () => {
    const kp = await X.genRegistryKeypair();
    const rogue = await X.genRegistryKeypair();
    const srcHash = await X.sha256B64(APP_SRC);
    const entry = await X.signEntry(kp.priv, { id: "poll", srcHash, permissions: ["storage"] });
    // 1) المصدر الحالي تعدل بعد التوقيع → رفض
    const v1 = await X.verifyEntry(kp.pub, entry, APP_SRC + "\n// تعديل خفي");
    assert.equal(v1.ok, false, "المصدر الحالي يخالف الموقّع");
    // 2) الأذونات تُعدل بعد التوقيع (إضافة إذن خفي) → رفض
    const v2 = await X.verifyEntry(kp.pub, { ...entry, permissions: ["storage", "host-postMessage"] }, APP_SRC);
    assert.equal(v2.ok, false, "الأذونات جزء من ما يوقَّع");
    // 3) توقيع بمفتاح غريب (السجل الحقيقي لا يعرفه) → رفض
    const rogueEntry = await X.signEntry(rogue.priv, { id: "poll", srcHash, permissions: ["storage"] });
    const v3 = await X.verifyEntry(kp.pub, rogueEntry, APP_SRC);
    assert.equal(v3.ok, false, "توقيع خارج السجل المرجعي يرفض");
    // 4) إذن غير معلوم يمنع التسجيل أصلًا
    await assert.rejects(() => X.signEntry(kp.priv, { id: "poll", srcHash, permissions: ["network"] }), /إذن غير معلوم/);
    // 5) بلا توقيع → رفض صريح
    const v5 = await X.verifyEntry(kp.pub, { id: "poll", srcHash, permissions: ["storage"] }, APP_SRC);
    assert.equal(v5.ok, false, "بلا توقيع");
  });

  test("ترتيب الأذونات لا يغير الصلاحية — والتوقيع محدد للمدخل نفسه", async () => {
    const kp = await X.genRegistryKeypair();
    const srcHash = await X.sha256B64(APP_SRC);
    const a = await X.signEntry(kp.priv, { id: "list", srcHash, permissions: ["storage", "no-network"] });
    const b = await X.signEntry(kp.priv, { id: "list", srcHash, permissions: ["no-network", "storage"] });
    // ECDSA عشوائي بطبيعته — توقيعان مختلفان لنفس المدخل وكلاهما يتحقق
    assert.notEqual(a.sig, b.sig);
    const v = await X.verifyEntry(kp.pub, a, APP_SRC);
    assert.equal(v.ok, true);
    const v2 = await X.verifyEntry(kp.pub, b, APP_SRC);
    assert.equal(v2.ok, true);
  });
});
