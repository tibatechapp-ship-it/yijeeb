"use strict";
/* ============================================================
   W5.1 (مراجعة 2026-12-21 — بنود المراجعتين الخارجية المُتحقق منها
   حيًا على main@2af86e9 قبل التطوير):
   - W6-01: تسريب نص «عرض مرة واحدة» إلى فهرس البحث الدائم (app.js).
   - W6-02 (R-04): tofu.js/identity-store.js خارج التخزين المسبق للـSW.
   - W6-03: build.gradle يُعدَّل بـsed دون استعادة في build-android.sh.
   - W6-04: overCap في prekey-guard يمسح 50 ألف مفتاح في كل طلب
     (استنزاف CPU) — التهدئة هنا بعقد سلوكي حتمي (حقن الزمن).
   - W6-05: ai-assist بلا تحميل كسول — المحمّل الجديد بعقد سلوكي حقيقي
     بعقد DOM محقون (لا كود محاكى: نفس المنطق يشتغل في المتصفح).
   - W6-06: فحص صحة Caddy في compose.
   الاختبارات السلوكية تفشل على الكود القديم — لا عقود نصية جامدة فقط.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "../..");
const Guard = require("../prekey-guard.js");

// ---------- W6-04: تهدئة المسح الإجباري عند السقف (سلوكي حتمي) ----------

const H = 60 * 60 * 1000;

test("W6-04-وحدة: overCap داخل تهدئة 5ث لا يمسح — fail-closed يرفض الجديد بلا مسح متكرر", () => {
  Guard._resetForTests();
  const tB = 1_700_000_000_000;
  const CAP = Guard.MAX_MAP_KEYS;
  // تعبئة حتى السقف بصلات طازجة (الشيفرة القديمة والجديدة متفقتان حتى هنا)
  for (let i = 1; i <= CAP; i++) Guard.allowOpkIssue(i, 5_000_000 + i, tB);
  assert.equal(Guard._statsForTests().requesters, CAP);
  // مسح دوري عند tS (منذ المسح السابق ساعة-1ث ≥ فترة 10 دقائق) — كل الصلات
  // عمرها أقل من نوافذها فتنجو كلها (الطالب/الزوج ساعة، الهدف يوم)
  const tS = tB + H - 1000;
  assert.equal(Guard.allowOpkIssue(900_001, 900_002, tS), false, "عند السقف: الجديد مرفوض (متوافق بين النسختين)");
  assert.equal(Guard._statsForTests().requesters, CAP, "الصلات نجت من المسح — طازجة بعد");
  // الآن نوافذ الطالب/الزوج انتهت للتو (ساعة+1ث) والخرائط عند السقف — طلب داخل
  // التهدئة (منذ المسح الأخير 2ث فقط): الشيفرة القديمة كانت تمسح 50 ألف مفتاح
  // في هذا الطلب وتقبل الجديد (والاستنزاف يتكرر في كل طلب لاحق)؛ الجديدة ترفض
  // fail-closed بلا مسح — والدليل أن الخرائط المنتهية ما تزال ممتلئة
  const t2 = tB + H + 1000;
  assert.equal(Guard.allowOpkIssue(900_003, 900_004, t2), false,
    "داخل التهدئة: رفض fail-closed دون مسح كل الخريطة في كل طلب");
  assert.equal(Guard._statsForTests().requesters, CAP,
    "الدليل السلوكي على عدم المسح: القديم كان يخلي خرائط الساعة المنتهية في هذا الطلب نفسه");
});

test("W6-04-وحدة: بعد انقضاء التهدئة يمسح مرة واحدة فيفتح المجال للجديد", () => {
  Guard._resetForTests();
  const tB = 1_700_000_000_000;
  const CAP = Guard.MAX_MAP_KEYS;
  for (let i = 1; i <= CAP; i++) Guard.allowOpkIssue(i, 5_000_000 + i, tB);
  const tS = tB + H - 1000; // مسح دوري تنجو منه كل الصلات الطازجة
  Guard.allowOpkIssue(900_001, 900_002, tS);
  // بعد تجاوز التهدئة (منذ المسح الأخير 6ث): مسح واحد يخلي خرائط الساعة المنتهية
  // والهدف اليومي يبقى حيًا بنافذته — والطلب المتتبع به يكمل طبيعيًا (تأخير لا إلغاء)
  const t3 = tS + 6000;
  assert.equal(Guard.allowOpkIssue(1, 5_000_001, t3), true,
    "التهدئة تأخير لا إلغاء — المنتهي يُمسح مرة والعمل الطبيعي يكمل");
  const st = Guard._statsForTests();
  assert.equal(st.pairs, 1);
  assert.equal(st.requesters, 1);
  assert.equal(st.targets, CAP, "سقف الهدف اليومي صالح بلا مسح لسجلاته الحية");
});

test("W6-04-وحدة: المسح الدوري المنتظم (SWEEP_INTERVAL_MS) لم يتأثر بالتهدئة", () => {
  Guard._resetForTests();
  const t0 = 1_700_000_000_000;
  for (let i = 1; i <= 50; i++) Guard.allowOpkIssue(i, 100000 + i, t0);
  assert.deepEqual(Guard._statsForTests(), { pairs: 50, requesters: 50, targets: 50 });
  assert.equal(Guard.allowOpkIssue(9999, 8888, t0 + 24 * H + 1000), true);
  assert.deepEqual(Guard._statsForTests(), { pairs: 1, requesters: 1, targets: 1 },
    "عقد R-01 الأصلي (التنظيف بعد يوم كامل) ما زال قائمًا — التهدئة للسقف حصرًا");
});

// ---------- W6-05: المحمّل الكسول لai-assist (سلوكي بعقد DOM محقون) ----------

const Loader = require("../../app/ai-assist-loader.js");

function makeFakeDom() {
  const children = [];
  const head = {
    appendChild(el) { children.push(el); return el; },
  };
  head.children = children;
  const doc = {
    head,
    documentElement: head,
    createElement(tag) {
      const el = { tag, src: "", async: false, onload: null, onerror: null, _listeners: [] };
      el.addEventListener = (ev, fn) => el._listeners.push([ev, fn]);
      return el;
    },
  };
  const win = {};
  return { doc, win, head };
}

test("W6-05-محمّل: وحدة موجودة مسبقًا تعود فورًا بلا حقن أي وسم script", async () => {
  const { doc, win, head } = makeFakeDom();
  win.YijAiAssist = { suggestLocalReplies: () => ({ suggestions: ["x"] }) };
  const L = Loader.createAiAssistLoader({ doc, win });
  const mod = await L.ensure();
  assert.equal(mod, win.YijAiAssist);
  assert.equal(head.children.length, 0, "لا جلب شبكي إطلاقًا حين الوحدة حاضرة");
});

test("W6-05-محمّل: عداءان متزامنان يشاركان وعدًا واحدًا ووسم script واحدًا — وينجحان معًا", async () => {
  const { doc, win, head } = makeFakeDom();
  const L = Loader.createAiAssistLoader({ doc, win });
  const p1 = L.ensure();
  const p2 = L.ensure();
  assert.notEqual(p1, null);
  assert.equal(p1, p2, "نفس الوعد — لا سباق جلب مزدوج");
  assert.equal(head.children.length, 1, "وسم واحد فقط للمسار نفسه");
  assert.equal(head.children[0].src, "/ai-assist.js");
  assert.equal(head.children[0].async, true);
  win.YijAiAssist = { ready: true };
  head.children[0].onload();
  const [m1, m2] = await Promise.all([p1, p2]);
  assert.equal(m1.ready, true);
  assert.equal(m2.ready, true);
});

test("W6-05-محمّل: فشل الجلب يرفض ثم يسمح بمحاولة لاحقة (لا وعد ميت للأبد)", async () => {
  const { doc, win, head } = makeFakeDom();
  const L = Loader.createAiAssistLoader({ doc, win });
  const p1 = L.ensure();
  head.children[0].onerror();
  await assert.rejects(p1, /فشل جلب/);
  const p2 = L.ensure();
  assert.notEqual(p2, p1, "محاولة جديدة بعد الفشل — وعد جديد ووسم جديد");
  assert.equal(head.children.length, 2);
  win.YijAiAssist = { ready: 2 };
  head.children[1].onload();
  const m = await p2;
  assert.equal(m.ready, 2);
});

test("W6-05-محمّل: onload بلا وحدة في النافذة يرفض ويسمح بإعادة المحاولة", async () => {
  const { doc, win, head } = makeFakeDom();
  const L = Loader.createAiAssistLoader({ doc, win });
  const p1 = L.ensure();
  head.children[0].onload(); // حمل الوسم لكن window.YijAiAssist غائب (ملف تالف/بصمة قديمة)
  await assert.rejects(p1, /غير موجودة/);
  const p2 = L.ensure(); // الوحدة ما تزال غائبة — محاولة جديدة بوسم جديد
  assert.equal(head.children.length, 2);
  win.YijAiAssist = { fixed: true };
  head.children[1].onload();
  assert.equal((await p2).fixed, true);
});

test("W6-05-ربط: openPanel يحمّل كسولًا وhandle يستهلك ردود المستوى 0 مع تدهور آمن", () => {
  const src = fs.readFileSync(path.join(ROOT, "app/assistant.js"), "utf8");
  assert.ok(src.includes("YijAiAssistLoader.ensure()"), "الفتح يحمّل الوحدة عبر المحمّل الجديد");
  assert.ok(src.includes("suggestLocalReplies"), "المحادثة العامة تستهلك ردود المستوى 0 المحلية");
  assert.ok(src.includes("asstFallback"), "غياب الوحدة يعود للقالب الافتراضي — تدهور آمن");
  const idx = fs.readFileSync(path.join(ROOT, "app/index.html"), "utf8");
  assert.ok(idx.includes("/ai-assist-loader.js"), "المحمّل مرجَع في index.html");
  assert.ok(!idx.includes('script src="/ai-assist.js"'), "الوحدة الثقيلة نفسها تبقى خارج التحميل المبكر (W5-03 محفوظ)");
});

// ---------- W6-01/W6-02/W6-03/W6-06: عقود الملفات (تفشل على الكود القديم) ----------

test("W6-01: appendViewOnce لا يفهرس نص عرض-مرة-واحدة في البحث الدائم", () => {
  const src = fs.readFileSync(path.join(ROOT, "app/app.js"), "utf8");
  const start = src.indexOf("function appendViewOnce(");
  assert.ok(start > 0, "appendViewOnce موجودة");
  const end = src.indexOf("\nfunction ", start + 1);
  const body = src.slice(start, end);
  assert.equal(body.includes("gidxFeed("), false,
    "نص الرسالة المكشوفة كان يدخل فهرس البحث الدائم ويبقى بعد الاستهلاك — مناقض لمعنى الميزة");
});

test("W6-02 (R-04): tofu.js وidentity-store.js في التخزين المسبق وCACHE >= v30", () => {
  const sw = fs.readFileSync(path.join(ROOT, "app/sw.js"), "utf8");
  const m = sw.match(/const CACHE = "yijeeb-v(\d+)"/);
  assert.ok(m && Number(m[1]) >= 30, "رقم الكاش رُفع — لا إعادة استخدام نسخة قديمة");
  assert.ok(sw.includes('"/tofu.js"'), "حارس TOFU مفقود — أول تشغيل أوفلاين يفشل");
  assert.ok(sw.includes('"/identity-store.js"'), "مخزن الهوية مفقود — أول تشغيل أوفلاين يفشل");
  assert.ok(sw.includes('"/ai-assist-loader.js"'), "محمّل المساعد مضبوط أوفلاين");
  assert.equal(sw.includes('"/ai-assist.js"'), false, "الوحدة الثقيلة تبقى كسولة — قرار W5-03 محفوظ");
});

test("W6-03: build-android.sh يستعيد build.gradle وينظف سلسلة الحزمة حتى java", () => {
  const sh = fs.readFileSync(path.join(ROOT, "scripts/build-android.sh"), "utf8");
  assert.ok(sh.includes("cleanup_android()"), "دالة تنظيف مسماة");
  assert.ok(sh.includes("trap cleanup_android EXIT"), "التنظيف مربوط بEXIT");
  assert.ok(sh.includes('cp "$TMPBACKUP"/build.gradle "$ROOT/android/app/build.gradle"'),
    "استعادة build.gradle عند الخروج — كانت تبقى متغيّرة بعد بناء مخصص");
  assert.ok(sh.includes('cp android/app/build.gradle "$TMPBACKUP/"'), "نسخ احتياطي قبل أي sed");
  assert.ok(sh.includes('while [[ "$d" == */java/* ]]'), "المشي الأب الفارغ محدود بجذر java");
  // بوابة نحوية حقيقية — سكربت تالف يفشل البناء في CI مبكرًا
  execFileSync("bash", ["-n", path.join(ROOT, "scripts/build-android.sh")]);
});

test("W6-06: خدمة caddy في compose بفحص صحة حقيقي على نقطة الإدارة المحلية", () => {
  const yml = fs.readFileSync(path.join(ROOT, "docker-compose.yml"), "utf8");
  const caddyIdx = yml.indexOf("  caddy:");
  assert.ok(caddyIdx > 0, "خدمة caddy موجودة");
  // الكتلة حتى أول مفتاح مستوى أعلى لاحق (مسافة اثنتان ثم حرف غير فراغ/تعليق)
  const rest = yml.slice(caddyIdx + 8);
  const m = rest.match(/\n  [^\s#]/);
  const block = m ? rest.slice(0, m.index) : rest;
  assert.ok(block.includes("healthcheck:"), "لا فحص صحة — كان عطل Caddy صامتًا مع restart متكرر بلا علم");
  assert.ok(block.includes("127.0.0.1:2019/config/"), "الفحص على نقطة الإدارة الداخلية غير المنشورة");
  assert.ok(block.includes("start_period"), "مهلة إقلاع قبل عد الفحوص الفاشلة");
});
