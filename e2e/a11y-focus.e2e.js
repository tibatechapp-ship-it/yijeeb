"use strict";
/* ============================================================
   a11y-focus.e2e — عودة التركيز بعد إغلاق النوافذ (بنود iPhone/VoiceOver):
   1) فتح نافذة ⇒ التركيز يدخلها (أول عنصر قابل للتركيز)
   2) إغلاقها ⇒ التركيز يعود لعنصر الفاتح نفسه
   حالتان حقيقيتان عبر UI: نافذة العبارة الاحتياطية (تظهر بعد التسجيل)
   والبحث الشامل (زر القائمة). Chromium — نفس نمط smoke.e2e.js.
   ============================================================ */
const { spawn } = require("child_process");
const { chromium } = require("playwright");
const fs = require("fs");
const os = require("os");
const path = require("path");

const PORT = 3218;
const BASE = `http://127.0.0.1:${PORT}`;
const SERVER = path.join(__dirname, "..", "server", "server.js");
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-a11y-focus-"));
let child = null;
let logs = "";

function wait(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function waitHealth() {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + "/health"); if (r.ok) return; } catch { /* */ }
    await wait(100);
  }
  throw new Error("server did not start\n" + logs);
}

(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, "..", "server"),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "a11y-focus-secret" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();

  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  try {
    await page.goto(BASE + "/");
    await page.waitForSelector("#auth:not(.hidden)", { timeout: 15000 });

    // ===== 1) نافذة العبارة الاحتياطية — الفاتح: زر التسجيل =====
    await page.click(".tab[data-mode=register]");
    await page.fill("#username", "a11y_focus_u");
    await page.fill("#password", "a11y-focus-pass-1");
    await page.click("#auth-submit");
    await page.waitForSelector("#recovery-modal:not(.hidden)", { timeout: 15000 });
    const inModal = await page.evaluate(() => document.activeElement && document.activeElement.closest("#recovery-modal") !== null);
    if (!inModal) throw new Error("التركيز لم يدخل نافذة العبارة عند فتحها: " + await page.evaluate(() => document.activeElement && (document.activeElement.id || document.activeElement.tagName)));
    console.log("✔ فتح نافذة العبارة ⇒ التركيز داخلها");

    await page.check("#ack-recovery");
    await page.click("#confirm-recovery");
    await page.waitForSelector("#recovery-modal.hidden", { timeout: 15000, state: "attached" });
    // زر التسجيل أخفى قسمه بتدفق الدخول — الضمانة أ11ي: التركيز على عنصر ظاهر (لا BODY)
    const focused = await page.evaluate(() => {
      const a = document.activeElement;
      return { id: a && (a.id || a.tagName), visible: a && a.offsetParent !== null };
    });
    if (!focused.visible) throw new Error("التركيز فقد إلى غير مرئي/BODY بعد إغلاق نافذة العبارة: " + focused.id);
    console.log("✔ إغلاق نافذة العبارة ⇒ التركيز على عنصر ظاهر (" + focused.id + ") — لا فقد إلى BODY");

    // ===== 2) البحث الشامل — الفاتح: زر القائمة في شريط التصفية =====
    await page.waitForSelector(".f-gsearch", { timeout: 15000 });
    await page.click(".f-gsearch");
    await page.waitForSelector("#gsearch-modal:not(.hidden)", { timeout: 15000 });
    const gIn = await page.evaluate(() => document.activeElement && document.activeElement.id === "gsearch-input");
    if (!gIn) throw new Error("التركيز لم يدخل خانة البحث: " + await page.evaluate(() => document.activeElement && (document.activeElement.id || document.activeElement.tagName)));
    console.log("✔ فتح البحث الشامل ⇒ التركيز في خانة البحث");

    await page.click("#close-gsearch");
    await page.waitForSelector("#gsearch-modal.hidden", { timeout: 15000, state: "attached" });
    const gBack = await page.evaluate(() => document.activeElement && document.activeElement.classList && document.activeElement.classList.contains("f-gsearch"));
    if (!gBack) throw new Error("التركيز لم يعود لزر البحث بعد الإغلاق: " + await page.evaluate(() => document.activeElement && (document.activeElement.id || document.activeElement.tagName)));
    console.log("✔ إغلاق البحث ⇒ التركيز عاد لزر الفتح (الفاتح)");

    console.log("A11Y-FOCUS PASS — دخول التركيز للنوافذ وعودته للفاتح على UI حقيقي");
  } catch (e) {
    console.error("A11Y-FOCUS FAIL:", e.message);
    console.error("LOGS:", logs.slice(-600));
    process.exitCode = 1;
  } finally {
    await browser.close().catch(() => {});
    if (child) { try { child.kill("SIGTERM"); } catch { /* */ } await wait(300); }
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
  }
})();
