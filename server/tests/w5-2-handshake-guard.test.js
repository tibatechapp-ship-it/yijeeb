"use strict";
/* ============================================================
   W5.2 (BK-009): حارس مصافحات Socket.IO الفاشلة — اختبارات سلوكية
   حتمية (حقن now). كل عقد يفشل على الكود القديم: كان io.use يمرر كل
   مصافحة فاشلة إلى verifyToken/SQLite بلا سقف ولا ذاكرة.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert/strict");
const G = require("../socket-handshake-guard.js");

test("BK-009-وحدة: 15 فشلًا في الدقيقة ثم يُرفض — والنافذة تُحرر بعد انقضائها", () => {
  G._resetForTests();
  const t0 = 1_700_000_000_000;
  for (let i = 0; i < G.IO_FAIL_MAX; i++) {
    assert.equal(G.checkFail("1.2.3.4", t0 + i), true, `المحاولة ${i + 1} داخل السقف مسموحة للفحص`);
    G.recordFail("1.2.3.4", t0 + i);
  }
  assert.equal(G.checkFail("1.2.3.4", t0 + G.IO_FAIL_MAX), false, "الفشل 16 في نفس النافذة يُرفض قبل JWT/SQLite");
  // عنوان آخر غير متأثر — العقوبة للعنوان المخالف حصرًا
  assert.equal(G.checkFail("5.6.7.8", t0 + 1), true);
  // بعد انقضاء نوافذ كل القيود (الأخير سُجل عند t0+14): العنوان يتحرر ويُمسح
  assert.equal(G.checkFail("1.2.3.4", t0 + G.IO_FAIL_WINDOW_MS + G.IO_FAIL_MAX + 1), true);
  assert.equal(G._statsForTests().ips, 0, "المسح خلى العناوين المنتهية — لا تراكم بلا سقف");
});

test("BK-009-وحدة: checkFail لا يسجل — الفشل لا يُحتسب إلا بrecordFail الصريح", () => {
  G._resetForTests();
  const t0 = 1_700_000_000_000;
  for (let i = 0; i < 50; i++) G.checkFail("9.9.9.9", t0 + i); // فحوص ناجحة متكررة
  assert.equal(G._statsForTests().ips, 0, "الفحص دون فشل لا يلوث الذاكرة");
  assert.equal(G.checkFail("9.9.9.9", t0 + 51), true);
});

test("BK-009-وحدة: سقف العناوين 10000 — الجديد لا يُتتبع (fail-open في التتبع حصرًا) والمتتبع يعمل", () => {
  G._resetForTests();
  const t0 = 1_700_000_000_000;
  for (let i = 1; i <= G.IO_FAIL_MAX_IPS; i++) G.recordFail("ip" + i, t0);
  assert.equal(G._statsForTests().ips, G.IO_FAIL_MAX_IPS);
  G.recordFail("new-ip", t0 + 1); // تجاوز السقف: لا إسقاط العناوين الموجودة ولا إضافة جديدة
  assert.equal(G._statsForTests().ips, G.IO_FAIL_MAX_IPS, "سقف الأمان يمنع نمو الذاكرة بلا إخلاء عشوائي");
  assert.equal(G.checkFail("ip1", t0 + 2), true, "المتتبع الحي ما زال يعمل ضمن سقفه");
  assert.equal(G.checkFail("new-ip", t0 + 2), true, "غير المتتبع يُسمح له — رفض الاختيار لا يُعمم");
});

test("BK-009-وحدة: تهدئة المسح عند السقف — درس W6-04 (لا مسح كل طلب)", () => {
  G._resetForTests();
  const tB = 1_700_000_000_000;
  for (let i = 1; i <= G.IO_FAIL_MAX_IPS; i++) G.recordFail("ip" + i, tB);
  assert.equal(G._statsForTests().ips, G.IO_FAIL_MAX_IPS);
  // مسح عند tS (منذ المسح السابق 60ث-2ث ≥ التهدئة) — القيود عمرها 58ث فتنجو
  // (نافذتها 60ث) ويبقى السقف قائمًا
  const tS = tB + G.IO_FAIL_WINDOW_MS - 2000;
  G.recordFail("extra", tS); // سقف العناوين يمنع إضافته — لكنه يحفز المسح المهدّأ
  assert.equal(G._statsForTests().ips, G.IO_FAIL_MAX_IPS, "القيود نجت — طازجة بعد، والجديد لم يدخل خريطة ممتلئة");
  // الآن القيود انتهت للتو (60ث+1ث) والخريطة عند السقف — فحص داخل التهدئة
  // (منذ المسح الأخير 3ث فقط): الكود القديم بلا تهدئة كان يمسح 10 آلاف عنوان
  // في هذا الطلب وكل طلب لاحق — الجديدة ترفض المسح حتى انقضاء التهدئة
  const t2 = tB + G.IO_FAIL_WINDOW_MS + 1000;
  assert.equal(G.checkFail("brand-new", t2), true, "غير المتتبع يُسمح — لا فشل مسجل له");
  assert.equal(G._statsForTests().ips, G.IO_FAIL_MAX_IPS,
    "الدليل السلوكي على عدم المسح: العناوين المنتهية ما تزال بالخريطة داخل التهدئة");
  // بعد تجاوز التهدئة (منذ المسح الأخير 6ث): مسح واحد يخلي المنتهي
  assert.equal(G.checkFail("brand-new", tB + G.IO_FAIL_WINDOW_MS + 4000), true);
  assert.equal(G._statsForTests().ips, 0, "التهدئة تأخير لا إلغاء — المنتهي يُمسح مرة واحدة");
});

test("BK-009-وحدة: ipFromHandshake يطابق دلالات trust proxy الموثقة", () => {
  G._resetForTests();
  const hs = (address, xff) => ({ handshake: { address, headers: xff ? { "x-forwarded-for": xff } : {} } });
  // بلا TRUST_PROXY: ترويسات XFF مهملة (خطر تزوير) — عنوان المقابس حصرًا
  assert.equal(G.ipFromHandshake(hs("10.0.0.1", "1.2.3.4, 5.6.7.8"), {}), "10.0.0.1");
  // TRUST_PROXY=1: آخر حلقة أضافها الوكيل المباشر الموثوق (مقاومة للتزوير)
  assert.equal(G.ipFromHandshake(hs("10.0.0.1", "1.2.3.4, 5.6.7.8"), { TRUST_PROXY: "1" }), "5.6.7.8");
  // TRUST_PROXY=1 بلا XFF: عنوان المقابس
  assert.equal(G.ipFromHandshake(hs("10.0.0.1", ""), { TRUST_PROXY: "1" }), "10.0.0.1");
  // TRUST_PROXY=0: صفر حلقة موثوقة — XFF مهمل حتى لو مضبوط
  assert.equal(G.ipFromHandshake(hs("10.0.0.1", "1.2.3.4"), { TRUST_PROXY: "0" }), "10.0.0.1");
  // مقبس غريب: unknown آمن
  assert.equal(G.ipFromHandshake({}, {}), "unknown");
});

test("BK-009-ربط: io.use في server.js يفحص الحارس قبل JWT ويسجل كل فشل مصادقة", () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const ROOT = path.resolve(__dirname, "../..");
  const src = fs.readFileSync(path.join(ROOT, "server/server.js"), "utf8");
  const idx = src.indexOf("io.use((socket, next) => {");
  assert.ok(idx > 0, "io.use موجود");
  const block = src.slice(idx, idx + 900);
  assert.ok(block.includes("ioGuard.checkFail(ip)"), "الفحص أولًا — قبل أي JWT/SQLite (كان الكود القديم يمرر كل مصافحة)");
  assert.ok(block.includes('next(new Error("rate_limited"))'), "الرفض برسالة rate_limited مميزة عن unauthorized");
  assert.equal(block.split("failAuth()").length - 1, 5, "مسارات الفشل الخمسة كلها تسجل عبر failAuth — لا مسار صامت");
});
