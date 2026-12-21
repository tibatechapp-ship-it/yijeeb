"use strict";
/* ============================================================
   مراجعة 2026-12-21 — مسار WebKit (محرك Safari/iPhone) للأساسيات:
   Chromium وحده لا يتحقق من Safari — هذا السكربت يسجل مستخدمين اثنين
   من الواجهة على WebKit، يرسل رسالة طرف-لطرف مشفرة بينهما، ويتحقق من:
   1) ظهور فقاعة الرسالة عند المستقبل.
   2) إعلان الرسالة الواردة لقارئ الشاشة عبر #sr-live (الوارد حصرًا —
      لا إعادة قراءة للسجل: ما وصل قبل فتح المحادثة لا يُعلن).
   التشغيل: node webkit-smoke.e2e.js
   (يتطلب: npx playwright install --with-deps webkit)
   ============================================================ */
const { webkit } = require("playwright");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");

const PORT = 3224;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-webkit-"));
const SERVER = path.join(__dirname, "..", "server", "server.js");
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

function genPublicKey() {
  // مفتاح P-256 حقيقي — الخادم يرفض الهويات العشوائية
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.generateKeys();
  return ecdh.getPublicKey("base64");
}

async function registerViaUi(page, username) {
  await page.goto(BASE + "/", { waitUntil: "domcontentloaded", timeout: 45000 });
  await page.click('[data-mode="register"]');
  await page.fill("#username", username);
  await page.fill("#password", "secret123");
  await page.click("#auth-submit");
  await page.waitForSelector("#recovery-modal:not(.hidden)", { timeout: 20000 });
  await page.check("#ack-recovery");
  await page.click("#confirm-recovery");
  await page.waitForSelector("#chat:not(.hidden)", { timeout: 20000 });
}

async function loginViaUi(page, username) {
  await page.goto(BASE + "/", { waitUntil: "domcontentloaded", timeout: 45000 });
  await page.fill("#username", username);
  await page.fill("#password", "secret123");
  await page.click("#auth-submit");
  await page.waitForSelector("#chat:not(.hidden)", { timeout: 20000 });
}

async function waitSocketReady(page, label) {
  await page.waitForFunction(() => !!(window.__ready && window.__ready.socket === true), null, { timeout: 20000 })
    .catch(() => { throw new Error(label + ": socket لم يتصل — " + logs.slice(-1500)); });
}

async function openFirstConv(page, label) {
  await page.waitForFunction(() => document.querySelector("#list") && document.querySelector("#list").children.length > 0, null, { timeout: 20000 })
    .catch(() => { throw new Error(label + ": قائمة المحادثات فارغة — " + logs.slice(-1500)); });
  await page.locator("#list > *").first().click();
}

(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, "..", "server"),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "webkit-e2e-secret" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();

  const browser = await webkit.launch({ headless: true });
  const userA = "wk_a" + Date.now().toString(36);
  const userB = "wk_b" + Date.now().toString(36);
  const MSG = "سلام من ويب كيت — رسالة طرف-لطرف";
  try {
    // ===== A يسجل من الواجهة على WebKit =====
    const ctxA = await browser.newContext({ viewport: { width: 390, height: 844 } }); // حجم iPhone فعليًا
    const pageA = await ctxA.newPage();
    await registerViaUi(pageA, userA);
    const tokenA = await pageA.evaluate(() => sessionStorage.getItem("yijeeb_token"));
    if (!tokenA) throw new Error("A: لا رمز بعد التسجيل");
    console.log("WebKit: تسجيل A من الواجهة ✓");

    // ===== B عبر API بمفتاح حقيقي + محادثة DM بين A وB =====
    const regB = await fetch(BASE + "/api/auth/register", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: userB, password: "secret123", publicKey: genPublicKey() }),
    });
    if (!regB.ok) throw new Error("تسجيل B عبر API فشل: " + regB.status + " " + await regB.text());
    const convRes = await fetch(BASE + "/api/conversations", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + tokenA },
      body: JSON.stringify({ type: "dm", members: [userB] }),
    });
    if (!convRes.ok) throw new Error("إنشاء المحادثة فشل: " + convRes.status);
    console.log("WebKit: B عبر API + محادثة DM ✓");

    // ===== B يدخل من الواجهة (سياق WebKit ثانٍ) ويفتح المحادثة — قبل إرسال A =====
    const ctxB = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const pageB = await ctxB.newPage();
    await loginViaUi(pageB, userB);
    await waitSocketReady(pageB, "B");
    await openFirstConv(pageB, "B");
    const liveBefore = await pageB.textContent("#sr-live");
    if (String(liveBefore || "").trim() !== "") throw new Error("#sr-live ليس فارغًا قبل أي رسالة: " + liveBefore);
    console.log("WebKit: دخول B + فتح المحادثة + المنطقة الحية فارغة ✓");

    // ===== A يعيد التحميل، يفتح المحادثة، يرسل عبر زر الإرسال المسمّى =====
    await pageA.reload({ waitUntil: "domcontentloaded" });
    await pageA.waitForSelector("#chat:not(.hidden)", { timeout: 20000 });
    await waitSocketReady(pageA, "A");
    await openFirstConv(pageA, "A");
    await pageA.fill("#msg-input", MSG);
    await pageA.click('#send-form button[type="submit"]');
    console.log("WebKit: A أرسل عبر زر الإرسال ✓");

    // ===== B يستقبل: فقاعة + إعلان قارئ الشاشة (الوارد حيًا) =====
    await pageB.waitForFunction((m) => document.querySelector("#messages") && document.querySelector("#messages").textContent.includes(m), MSG, { timeout: 25000 })
      .catch(() => { throw new Error("B: فقاعة الرسالة لم تظهر — " + logs.slice(-1500)); });
    await pageB.waitForFunction((m) => {
      const live = document.getElementById("sr-live");
      return live && live.textContent.includes(m);
    }, MSG, { timeout: 15000 })
      .catch(() => { throw new Error("B: #sr-live لم يعلن الرسالة الواردة — " + logs.slice(-1500)); });
    const liveAttr = await pageB.getAttribute("#sr-live", "aria-live");
    if (liveAttr !== "polite") throw new Error("#sr-live بلا aria-live=polite: " + liveAttr);
    const liveText = (await pageB.textContent("#sr-live")).trim();
    console.log("WebKit: فقاعة الرسالة + إعلان قارئ الشاشة ✓ — النص المعلن:", liveText.slice(0, 80));

    await browser.close();
    child.kill();
    console.log("===================================");
    console.log("webkit-smoke PASS — تسجيل ودخول ورسالة E2EE وإعلان SR على WebKit (390×844)");
    process.exit(0);
  } catch (e) {
    console.error("webkit-smoke FAIL:", e.message);
    console.error(logs.slice(-2000));
    try { await browser.close(); } catch { /* */ }
    child.kill();
    process.exit(1);
  }
})();
