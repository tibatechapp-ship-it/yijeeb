"use strict";
/* ============================================================
   مراجعة 2026-12-21 — اختبار PWA حقيقي: معايير التثبيت والتحديث من نسخة سابقة
   المسار واقعي بالكامل: الخادم يخدم "النسخة السابقة" من /sw.js أولًا (عنوان
   واحد يتغير محتواه — كما في النشر الفعلي)، تُبذر ذاكرة إصدار عتيق
   (yijeeb-v25-junk) وذاكرة نموذج ASR (yijeeb-asr-v1 بنموذج مزيف كأن المستخدم
   نزّله)، ثم يُكتب app/sw.js بالنسخة المستودعية الحقيقية ويُعاد تحميل الصفحة —
   المتصفح يجلب البايتات الجديدة فيثبت activate الحقيقي: يسبق التخزين، يمسح
   كل yijeeb-v<رقم> القديمة، ويحمي نموذج ASR (عقد asr-clear في نفس الملف).
   التحقق سلوكي صرف من داخل الصفحة — بلا محاكاة بديلة للكود.
   التشغيل: node pwa.e2e.js — يتطلب npx playwright install --with-deps chromium
   ============================================================ */
const { chromium } = require("playwright");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const PORT = 3225;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-pwa-"));
const SERVER = path.join(__dirname, "..", "server", "server.js");
const APP_DIR = path.join(__dirname, "..", "app");
const APP_SW = path.join(APP_DIR, "sw.js");
let child = null;
let logs = "";

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitHealth() {
  for (let i = 0; i < 100; i++) {
    try { const r = await fetch(BASE + "/health"); if (r.ok) return; } catch { /* */ }
    await wait(100);
  }
  throw new Error("server did not start\n" + logs.slice(-3000));
}

/* النسخة المستودعية الحقيقية — تُقرأ قبل أي كتابة وتُعاد في كل الخروج */
const REAL_SW_SOURCE = fs.readFileSync(APP_SW, "utf8");
if (!REAL_SW_SOURCE.includes('const CACHE = "yijeeb-v')) {
  throw new Error("app/sw.js ليس بالشكل المتوقع — أوقف التشغيل قبل اللمس");
}
/* "النسخة السابقة" — بنية sw.js بإصدار أقدم وبذرة أصغر، كما كانت منشورة قبل التحديث */
const OLD_SW_SOURCE = `const CACHE = "yijeeb-v26-oldtest";
const ASSETS = ["/", "/index.html"];
self.addEventListener("install", (e) => e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting())));
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", (e) => {});
`;

(async () => {
  // اكتب النسخة السابقة مؤقتًا — الخادم سيخدمها كـ"آخر نشر"
  fs.writeFileSync(APP_SW, OLD_SW_SOURCE);
  let restored = false;
  const restore = () => { if (!restored) { fs.writeFileSync(APP_SW, REAL_SW_SOURCE); restored = true; } };

  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, "..", "server"),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "pwa-e2e-secret" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });

  const browser = await chromium.launch({ headless: true });
  try {
    await waitHealth();

    // ===== 1) معايير التثبيت عبر HTTP =====
    const manRes = await fetch(BASE + "/manifest.json");
    if (!manRes.ok) throw new Error("manifest.json رمز " + manRes.status);
    const man = JSON.parse(await manRes.text());
    if (!man.name.includes("يجيب") || man.short_name !== "يجيب") throw new Error("المانيفست بلا الاسم الموحد: " + man.name);
    if (man.display !== "standalone") throw new Error("display ليست standalone: " + man.display);
    const iconSrcs = (man.icons || []).map((i) => i.src);
    for (const need of ["/icons/icon-192.png", "/icons/icon-512.png"]) {
      if (!iconSrcs.includes(need)) throw new Error("المانيفست لا يعلن " + need);
      const ir = await fetch(BASE + need);
      if (!ir.ok) throw new Error(need + " رمز " + ir.status);
      const buf = Buffer.from(await ir.arrayBuffer());
      if (buf.length < 1000 || buf.slice(1, 4).toString("latin1") !== "PNG") throw new Error(need + " ليس PNG سليمًا");
    }
    const swRes = await fetch(BASE + "/sw.js");
    if (!swRes.ok) throw new Error("sw.js رمز " + swRes.status);
    if (!String(swRes.headers.get("cache-control") || "").includes("no-cache")) {
      throw new Error("sw.js مخزن — التحديث سيتأخر (عقد M-03): " + swRes.headers.get("cache-control"));
    }
    console.log("PWA: معايير التثبيت ✓ — الاسم يجيب، standalone، أيقونتان PNG سليمتان، sw.js بلا تخزين");

    // ===== 2) النسخة السابقة تتحكم ثم تُبذر الذاكرات =====
    const page = await browser.newPage();
    await page.goto(BASE + "/", { waitUntil: "domcontentloaded", timeout: 45000 });
    await page.waitForFunction(() => !!(navigator.serviceWorker && navigator.serviceWorker.controller), null, { timeout: 25000 })
      .catch(() => { throw new Error("النسخة السابقة لم تتحكم بالصفحة — " + logs.slice(-1500)); });
    await page.evaluate(async () => {
      const junk = await caches.open("yijeeb-v25-junk");
      await junk.put("/junk-entry.txt", new Response("stale"));
      const asr = await caches.open("yijeeb-asr-v1");
      await asr.put("/asr-model-fake.bin", new Response("fake-model-bytes"));
    });
    console.log("PWA: النسخة السابقة (v26) تتحكم + بُذرت ذاكرة عتيقة وذاكرة ASR ✓");

    // ===== 3) النشر الجديد: بايتات /sw.js تتغير فعليًا ثم إعادة زيارة =====
    fs.writeFileSync(APP_SW, REAL_SW_SOURCE);
    await page.reload({ waitUntil: "domcontentloaded" });
    // انتظار النتيجة السلوكية الكاملة للتحديث: v27 ثابتة، العتيقتان مسحتات،
    // النموذج بقي، والتخزين المسبق اكتمل (caches.match لا يُنشئ ذاكرة)
    await page.waitForFunction(async () => {
      const keys = await caches.keys();
      if (!keys.includes("yijeeb-v27")) return false;
      if (keys.includes("yijeeb-v26-oldtest") || keys.includes("yijeeb-v25-junk")) return false;
      const model = await caches.match("/asr-model-fake.bin", { cacheName: "yijeeb-asr-v1" });
      if (!model) return false;
      const manifest = await caches.match("/manifest.json", { cacheName: "yijeeb-v27" });
      const icon = await caches.match("/icons/icon-192.png", { cacheName: "yijeeb-v27" });
      return !!(manifest && icon);
    }, null, { timeout: 30000, polling: 400 })
      .catch(() => page.evaluate(async () => JSON.stringify({ keys: await caches.keys(), controlled: !!(navigator.serviceWorker && navigator.serviceWorker.controller) }))
        .then((s) => { throw new Error("التحديث لم يكتمل سلوكيًا خلال 30 ثانية — الحالة: " + s + " — " + logs.slice(-1200)); }));
    console.log("PWA: التحديث ✓ — v27 مثبتة، العتيقتان (v26/v25) مسحتات، نموذج ASR بقي، التخزين المسبق مكتمل");

    // ===== 4) الإعادة: التحكم بنسخة /sw.js الجديدة والتطبيق يعمل =====
    await page.reload({ waitUntil: "domcontentloaded" });
    await page.waitForFunction(() => !!(navigator.serviceWorker && navigator.serviceWorker.controller
      && navigator.serviceWorker.controller.scriptURL.endsWith("/sw.js")), null, { timeout: 20000 })
      .catch(() => { throw new Error("بعد الإعادة فقد التحكم — " + logs.slice(-1500)); });
    await page.waitForSelector("#chat, #auth", { timeout: 20000 });
    console.log("PWA: إعادة التحميل — التحكم /sw.js مستمر والتطبيق يعمل ✓");

    await browser.close();
    child.kill();
    restore();
    console.log("===================================");
    console.log("pwa-e2e PASS — تثبيت وتحديث من نسخة سابقة بحماية نموذج ASR");
    process.exit(0);
  } catch (e) {
    console.error("pwa-e2e FAIL:", e.message);
    console.error(logs.slice(-2000));
    try { await browser.close(); } catch { /* */ }
    child.kill();
    restore();
    process.exit(1);
  }
})();
