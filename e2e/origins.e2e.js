"use strict";
/* ============================================================
   اختبار E2E — P0-02: حاجز الأصول الخارجية في متصفح حقيقي
   يفتح التطبيق ويعترض كل طلبات الشبكة: أي مضيف غير الأصل نفسه = فشل.
   (الخطوط محلية، ولا سكربت خارجي إلا GIS عند تفعيل الدخول عبر جوجل —
   وهذا الاختبار يشتغل بلا GOOGLE_CLIENT_ID فلا مرور لأي خارجي.)
   التشغيل: node origins.e2e.js
   ============================================================ */
const { chromium } = require("playwright");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const PORT = 3223;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-e2e-origins-"));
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

(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, "..", "server"),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "origins-e2e-secret", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();

  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  const external = [];
  const allowedHosts = new Set([`127.0.0.1:${PORT}`, `localhost:${PORT}`]);
  page.on("request", (req) => {
    const u = req.url();
    if (!/^https?:\/\//.test(u)) return; // data:/blob:/about:
    const host = new URL(u).host;
    if (!allowedHosts.has(host)) external.push(u);
  });
  const failures = [];
  page.on("requestfailed", (req) => {
    if (!req.url().startsWith(BASE)) failures.push(req.url());
  });

  await page.goto(BASE + "/", { waitUntil: "domcontentloaded" });
  await page.waitForLoadState("networkidle");
  await wait(1500); // تهيئة SW/الوحدات إن كانت تجلب شيئًا

  await browser.close();
  const clean = child.exitCode;
  child.kill("SIGKILL");

  if (external.length) {
    console.error("[origins-e2e] طلبات خارجية غير مصرح بها:", external);
    process.exit(1);
  }
  console.log("[origins-e2e] OK — كل طلبات الشبكة إلى الأصل نفسه (127.0.0.1)");
  process.exit(0);
})().catch((e) => {
  console.error("[origins-e2e] FAIL:", e.message, "\n", logs.slice(-2000));
  if (child) child.kill("SIGKILL");
  process.exit(1);
});
