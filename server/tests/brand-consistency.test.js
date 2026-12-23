"use strict";
// ============================================================
// مراجعة 2026-12-21 — فحص العلامة التجارية الآلي + عقود ذاكرة عامل الخدمة:
// يوحّد الاسم يجيب / Yijeeb عبر كل السطوح (الواجهة، PWA، Android، القواميس
// الثلاثة) ويحميه من الانحراف الصمت، ويثبت عقد التحديث: مسح ذاكرات أصول
// الإصدارات القديمة حصرًا مع حماية نموذج ASR (المسح بموافقة المستخدم حصرًا).
// كل التحقق قراءة ملفات المستودع نفسها — لا شبكة ولا متصفح.
// ============================================================
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..", "..");
const read = (p) => fs.readFileSync(path.join(ROOT, p), "utf8");

test("علامة 1) الواجهة: العنوان وعناوين PWA بالاسم الموحد يجيب — Yijeeb", () => {
  const h = read("app/index.html");
  assert.match(h, /<title>يجيب[^<]*<\/title>/, "<title> يبدأ بالاسم العربي الموحد");
  assert.match(h, /<meta name="apple-mobile-web-app-title" content="يجيب" \/>/);
  assert.match(h, /<meta property="og:site_name" content="يجيب — Yijeeb" \/>/,
    "og:site_name يجمع الشكلين الرسميين معًا");
  assert.match(h, /<link rel="manifest" href="\/manifest\.json" \/>/, "المانيفست مربوط");
});

test("علامة 2) المانيفست: الاسم والاختصار والعرض والاتجاه بالشكل الموحد", () => {
  const m = JSON.parse(read("app/manifest.json"));
  assert.ok(m.name.includes("يجيب"), "name يحوي يجيب: " + m.name);
  assert.strictEqual(m.short_name, "يجيب", "short_name الاسم العربي الموحد");
  assert.strictEqual(m.display, "standalone", "display standalone لمعايير التثبيت");
  assert.strictEqual(m.lang, "ar");
  assert.strictEqual(m.dir, "rtl");
  assert.ok(m.theme_color && m.background_color, "ألوان الثيم معرفة");
  const icons = m.icons || [];
  const sizes = icons.map((i) => String(i.src));
  for (const need of ["/icons/icon-192.png", "/icons/icon-512.png"]) {
    assert.ok(sizes.includes(need), "المانيفست يعلن " + need);
    const file = path.join(ROOT, "app", need);
    // KWAEN-6 (CodeQL file-system-race #35): قراءة ذرية بلا exists/stat مسبقة —
    // فشل القراءة نفسه هو الفحص (fail-closed) فلا نافذة سباق بين الفحص والاستخدام
    let png = null;
    try { png = fs.readFileSync(file); } catch { png = null; }
    assert.ok(png && png.length > 1000, "أيقونة موجودة وغير فارغة فعليًا: " + need);
    assert.ok(png && png.slice(1, 4).toString("latin1") === "PNG", "توقيع PNG سليم: " + need);
  }
});

test("علامة 3) القواميس الثلاثة: appName يجيب/Yijeeb/Yijeeb بلا انحراف", () => {
  const i = read("app/i18n.js");
  assert.match(i, /appName: "يجيب"/, "ar");
  assert.match(i, /appName: "Yijeeb"/, "en");
  const hits = (i.match(/appName: "(Yijeeb|يجيب)"/g) || []).length;
  assert.strictEqual(hits, 3, "appName معرف في القواميس الثلاثة بالضبط (وجدت " + hits + ")");
});

test("علامة 4) Android: appName يجيب والـlabel مشتق منه لا نصًا مكررًا", () => {
  const s = read("android/app/src/main/res/values/strings.xml");
  assert.match(s, /<string name="appName">يجيب<\/string>/);
  const man = read("android/app/src/main/AndroidManifest.xml");
  assert.match(man, /android:label="@string\/appName"/,
    "الـlabel مرجع للمورد نفسه — الاسم يُوحَّد من مكان واحد");
});

test("علامة 5) لا انحراف كتابي: لا بدائل للاسم في أي سطر مُشحَّن", () => {
  // البدائل التي ظهرت تاريخيًا في النطاق العربي واللاتيني — أي ظهور مستقبلي فشل
  const drift = /(ييجيب|يِجيب|يجييب|Yijeep|Yjeep|Yijeeeb)/;
  const offenders = [];
  const walk = (dir, exts) => {
    // KWAEN-6 (CodeQL file-system-race #36): readdir بـwithFileTypes يعطي النوع من
    // فهرسة الدليل نفسها — لا statSync لكل عنصر فلا نافذة بين فحص النوع والقراءة،
    // والروابط الرمزية تُتجاهل (Dirent لا يتبعها) بدل مضاهاة statSync التي تتبعها
    for (const d of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, d.name);
      if (d.isDirectory()) { walk(p, exts); continue; }
      if (!exts.some((e) => d.name.endsWith(e))) continue;
      if (drift.test(fs.readFileSync(p, "utf8"))) offenders.push(path.relative(ROOT, p));
    }
  };
  walk(path.join(ROOT, "app"), [".html", ".js", ".json", ".css"]);
  walk(path.join(ROOT, "android"), [".xml", ".kt", ".java"]);
  assert.deepStrictEqual(offenders, [], "لا كتابات بديلة للاسم في: " + offenders.join(", "));
});

test("علامة 6) عقد ذاكرة عامل الخدمة: تحديث الأصول يحمي نموذج ASR", () => {
  const sw = read("app/sw.js");
  assert.match(sw, /const CACHE = "yijeeb-v\d+"/, "اسم ذاكرة الأصول مصدَّر");
  assert.match(sw, /const ASR_CACHE = "yijeeb-asr-/, "ذاكرة نموذج ASR منفصلة معلنة");
  // الفلتر الجديد: ذاكرات الإصدارات القديمة حصرًا — وليس k !== CACHE الأعمى
  // الذي كان يمسح yijeeb-asr-v1 عند كل ترقية فيعيد تنزيل النموذج صمتًا
  assert.ok(sw.includes("/^yijeeb-v\\d+/.test(k) && k !== CACHE"),
    "activate يمسح yijeeb-v<رقم> القديمة حصرًا ويحمي yijeeb-asr-*");
  assert.doesNotMatch(sw, /filter\(\(k\) => k !== CACHE\)/,
    "لا فلتر أعمى يمسح كل ما عدا الإصدار الحالي");
  // عقد asr-clear: المسح الصريح بموافقة المستخدم موجود ويعود للعميل
  assert.match(sw, /asr-clear/);
  assert.match(sw, /الحزمة لا تُمسح عند ترقية كاش الأصول/);
});

test("علامة 7) عقد التخزين المسبق: المانيفست والأيقونات والخطوط داخل ASSETS", () => {
  const sw = read("app/sw.js");
  for (const need of ["/manifest.json", "/icons/icon-192.png", "/icons/icon-512.png",
    "/fonts/fonts.css", "/fonts/cairo-arabic.woff2"]) {
    assert.ok(sw.includes('"' + need + '"'), "ASSETS يسبق تخزين " + need + " — أوفلاين كامل");
  }
});

test("علامة 8) عقد عدم تخزين sw.js — التحديث لا يحتجز حتى يوم (M-03)", () => {
  const s = read("server/server.js");
  assert.match(s, /p\.endsWith\("sw\.js"\)[^\n]*no-cache/,
    "sw.js يخدم بلا تخزين كي يصل التحديث فورًا");
});
