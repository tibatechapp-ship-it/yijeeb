"use strict";
/* ============================================================
   اختبار E2E لدورة حياة الجلسة (YJ-11 / ADR-008 — جولة المراجعة 2026-12-17)
   يقفز فوق الدخان الأساسي ويثبت سلوك العميل الحقيقي في متصفح فعلي:
   أ) إصدار الزوج عند التسجيل (توكن وصول قصير + رمز تحديث) والبقاء بعد الانتهاء
   ب) التجديد الصامت عند إعادة التحميل برمز منتهٍ — بلا خروج زائف
   ج) التعافي الذاتي لـapi() بعد الانتهاء (401 token_expired → تجديد → نجاح)
   د) رفع مرفق عبر مسار الواجهة الحقيقي (sendFile) برمز منتهٍ — يعمل (W-1)
   هـ) كشف إعادة الاستخدام: رمز مدوَّر عاد ⇒ 401 + موت العائلة (حتى الجديد)
   التشغيل: node token-refresh.e2e.js   (يقلع خادمًا معزولًا على 3220)
   ============================================================ */
const { chromium } = require("playwright");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const PORT = 3220;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-refresh-"));
const SERVER = path.join(__dirname, "..", "server", "server.js");
let child = null;
let logs = "";

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitHealth() {
  for (let i = 0; i < 100; i++) {
    try { const r = await fetch(BASE + "/health"); if (r.ok) return; } catch { /* */ }
    await wait(100);
  }
  throw new Error("server did not start\n" + logs);
}

// W3 (FE-002): رمز التحديث الحقيقي في كوكي HttpOnly — يُقرأ عبر Playwright (CDP)
// لا عبر سكربت الصفحة، وهذا بذاته هو التأكيد الأمني: الصفحة عاجزة عن قراءته
async function refreshCookieOf(page) {
  // بلا مرشح URL — فلترة Playwright تطابق المسار، وكوكي الجلسة بمسار
  // /api/auth لا يظهر عند طلب أصل الجذر، والخصائص تُفحص على العنصر نفسه
  const cookies = await page.context().cookies();
  return cookies.find((c) => c.name === "yijeeb_r") || null;
}

// فك حمولة JWT دون تحقق (رمزنا نحن على 127.0.0.1) — نقرأ iat/exp فقط للتأكد من الدوران
function payloadOf(token) {
  const p = String(token || "").split(".");
  if (p.length !== 3) throw new Error("not a JWT");
  return JSON.parse(Buffer.from(p[1].replace(/-/g, "+").replace(/_/g, "/"), "base64").toString());
}

let passed = 0;
function ok(name, cond) {
  if (!cond) throw new Error("فشل: " + name);
  passed++;
  console.log("  ✔ " + name);
}

async function register(page, uname) {
  await page.goto(BASE + "/", { waitUntil: "domcontentloaded", timeout: 45000 });
  await page.click('[data-mode="register"]');
  await page.fill("#username", uname);
  await page.fill("#password", "secret123");
  await page.click("#auth-submit");
  await page.waitForSelector("#recovery-modal:not(.hidden)");
  await page.check("#ack-recovery");
  await page.click("#confirm-recovery");
  await page.waitForSelector("#chat:not(.hidden)");
}

(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, "..", "server"),
    env: {
      ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "e2e-refresh-secret",
      ACCESS_TOKEN_TTL: "2s",        // توكن وصول قصير جدًا — يجعل كل سيناريو «انتهى» يحدث خلال ثوانٍ
      REFRESH_GRACE_MS: "200",       // سماحية ضيقة لكشف إعادة الاستخدام بسرعة الاختبار
      METRICS_KEY: "e2e-metrics-key", // لقراءة عدّاد كشف إعادة الاستخدام من الخادم نفسه
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();

  const browser = await chromium.launch({ headless: true });
  // W3 (FE-002): سياق مستقل لكل صفحة — عازلان حقيقيان (كوكي + تخزين لكل سياق).
  // كان السياق المشترك يعني أن التجديد الصامت بالكوكي في pageB استهلك رمز A
  // المدوّر خارج السماحية فقتل عائلته — سلوك حقيقي لعائلة مشتركة، والعقد هنا
  // يقيس سلوك جهازين مستقلين لا جهازًا واحدًا بتبويبين.
  const page = await (await browser.newContext()).newPage();
  const pageB = await (await browser.newContext()).newPage();
  try {
    /* (أ) إصدار الزوج عند التسجيل */
    const uname = "rf" + Date.now().toString(36);
    const rts = "rr" + Date.now().toString(36);
    await register(page, uname);
    await register(pageB, rts);
    const pair = await page.evaluate(() => ({ token: sessionStorage.getItem("yijeeb_token") }));
    const rCookie = await refreshCookieOf(page);
    ok("الزوج مُصدر عند التسجيل (توكن sessionStorage + كوكي HttpOnly)",
      !!pair.token && !!rCookie && String(rCookie.value).length >= 20);
    ok("خصائص الكوكي الأمنية صارمة (httpOnly+sameSite=Strict+path=/api/auth)",
      rCookie && rCookie.httpOnly === true && rCookie.sameSite === "Strict" && rCookie.path === "/api/auth");
    const p0 = payloadOf(pair.token);
    ok("TTL توكن الوصول = 2ث كما ضُبط", (p0.exp - p0.iat) === 2);

    // محادثة DM حقيقية بين الطرفين — من داخل الصفحة عبر api() نفسها:
    // التوكن عمره 2ث فقط، والإنشاء هنا بعد تسجيل الطرف الثاني يمرّ حتمًا على
    // التعافي الذاتي (401 token_expired → تجديد → نجاح) — أول إثبات مبكر له
    const dmId = await page.evaluate(async (rt) => {
      const d = await api("/api/conversations", {
        method: "POST", body: JSON.stringify({ type: "dm", members: [rt] }),
      });
      return d.id;
    }, rts);
    if (!dmId) throw new Error("DM not created");

    // A يفتح المحادثة — المفتاح النشط جاهز للرفع
    await page.reload();
    await page.waitForSelector("#list .conv");
    await page.click(`#list .conv:has-text("${rts}")`);
    await page.waitForSelector("#chat-area:not(.hidden)");
    await page.waitForFunction(() => window.__ready && window.__ready.conv && window.__ready.key && window.__ready.socket);

    /* (د-أساس) رفع مرفق برمز حي — صحة المسار قبل اختبار الانتهاء */
    await page.evaluate(() => sendFile(new File([new Uint8Array([1, 2, 3, 4])], "baseline.txt"), "file"));
    await page.waitForSelector("#messages .msg", { timeout: 20000 });
    ok("رفع مرفق أساسي برمز حي يعمل (أساس العدّ)", true);

    /* (ب) إعادة تحميل برمز منتهٍ — التجديد الصامت بلا خروج زائف */
    await wait(2600); // التوكن (2ث) انتهى
    const preTtl = await page.evaluate(() => sessionStorage.getItem("yijeeb_token"));
    const preCookie = await refreshCookieOf(page);
    await page.reload();
    await page.waitForSelector("#chat:not(.hidden)");
    const after = await page.evaluate(() => ({ token: sessionStorage.getItem("yijeeb_token") }));
    const afterCookie = await refreshCookieOf(page);
    ok("بقاء الجلسة بعد إعادة التحميل برمز منتهٍ (كوكي HttpOnly + تجديد صامت)",
      !!(after.token && afterCookie && afterCookie.value));
    ok("توكن الوصول دوّر (iat/القيمة تغيّرتا)", after.token !== preTtl);
    ok("رمز التحديث دوّر في الكوكي (القديم استُخدم للتجديد)",
      afterCookie.value !== preCookie.value && afterCookie.value !== rCookie.value);
    ok("لا نسخة نصية لرمز التحديث يقرؤها سكربت الصفحة",
      (await page.evaluate(() => localStorage.getItem("yijeeb_refresh"))) === null);

    /* (ج) التعافي الذاتي لـapi() بعد الانتهاء دون إعادة تحميل */
    // ملاحظة: إعادة التحميل في (ب) تغلق المحادثة النشطة — نعيد فتحها قبل الحكم على __ready
    await page.waitForSelector("#list .conv");
    await page.click(`#list .conv:has-text("${rts}")`);
    await page.waitForSelector("#chat-area:not(.hidden)");
    await page.waitForFunction(() => window.__ready && window.__ready.conv && window.__ready.key && window.__ready.socket);
    await wait(2600); // انتهى التوكن المُجدد أيضًا (2ث)
    const me = await page.evaluate(() => api("/api/auth/me"));
    ok("api() تجدد بصمت بعد الانتهاء ثم نجحت (401 token_expired → تجديد → 200)", !!me.user && me.user.username === uname);
    const healed = await page.evaluate(() => sessionStorage.getItem("yijeeb_token"));
    ok("الرمز بعد التعافي الذاتي جديد ومخزّن", healed && payloadOf(healed).iat > p0.iat);
    const healedRef = (await refreshCookieOf(page)).value;

    /* (د) رفع مرفق عبر المسار الحقيقي برمز منتهٍ — الوصية الجديدة (W-1) */
    await wait(2600); // انتهى مرة أخرى — الرفع القادم يمر على ensureFreshToken الداخلية
    await page.evaluate(() => sendFile(new File([new Uint8Array([9, 8, 7, 6])], "after-expiry.txt"), "file"));
    await page.waitForFunction(() => document.querySelectorAll("#messages .msg").length >= 2, { timeout: 20000 });
    ok("رفع مرفق ثانٍ برمز منتهٍ نجح (تجديد استباقي داخلي)", true);
    const afterUploadRef = (await refreshCookieOf(page)).value;

    /* (هـ) كشف إعادة الاستخدام: رمز مدوَّر عاد ⇒ 401، والعائلة كلها تموت */
    // حتمية: نتجاوز سماحية السباق (200ms هنا) بوقت مريح — الدوران في (د) علّم
    // healedRef used_at منذ لحظة، وأي عودة له بعد السماحية = إساءة
    await wait(1500);
    const reuse = await fetch(BASE + "/api/auth/refresh", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh: healedRef }), // مدوَّر قديم (استُخدم في (د))
    });
    ok("رمز مدوَّر عاد بعد السماحية ⇒ 401", reuse.status === 401);
    const family = await fetch(BASE + "/api/auth/refresh", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh: afterUploadRef }), // الأحدث نفسه — العائلة ماتت
    });
    ok("حتى أحدث رمز في العائلة ميت بعد الكشف (إبطال العائلة)", family.status === 401);
    const metricsRes = await fetch(BASE + "/metrics", { headers: { "x-api-key": "e2e-metrics-key" } });
    const metricsText = await metricsRes.text();
    const reuseCount = parseInt((metricsText.match(/refresh_reuse_detected(?:\D*)(\d+)/) || [])[1] || "0", 10);
    ok("مقياس الخادم refresh_reuse_detected ≥ 1 (الخادم يرى الإساءة بنفسه)", reuseCount >= 1);

    console.log(`\n  النتيجة: ${passed}/${passed} تأكيدًا خضراء — دورة حياة الجلسة مثبتة في متصفح حقيقي`);
  } catch (e) {
    console.error("\n✖ فشل:", e.message);
    console.error("LOGS:", logs.slice(-3000));
    process.exitCode = 1;
  } finally {
    try { await browser.close(); } catch { /* */ }
    if (child) { try { child.kill("SIGTERM"); } catch { /* */ } }
    await wait(300);
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
  }
})();
