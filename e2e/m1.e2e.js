"use strict";
/* ============================================================
   اختبار E2E للمرحلة 1 (M1.2/M1.3/M1.4 — القضية #14)
   يقفز فوق الدخان الأساسي (smoke.e2e.js) ويثبت ما أضافته المرحلة 1:
   أ) نقل نموذج ASR داخل Service Worker: كاش-أولًا ثم أوفلاين حقيقي
   ب) التحكم الإيجابي لسجل الإيقاف الموحد داخل متصفح حقيقي (M1.4)
   ج) أداة قياس ADR-003 تعمل كاملة بمحرك حتمي stub وتصدّر JSON (M1.3)
   التشغيل: node m1.e2e.js   (يقلع خادمًا معزولًا على 3219)
   ============================================================ */
const { chromium } = require("playwright");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const PORT = 3219;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-m1-"));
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

function cleanup() {
  if (child) try { child.kill(); } catch { /* */ }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
}

// WAV بسيط أحادي القناة 16kHz — مدخل صالح لفك AudioContext في المتصفح
function makeWav(seconds = 1.2) {
  const rate = 16000, n = Math.floor(rate * seconds);
  const data = Buffer.alloc(n * 2);
  for (let i = 0; i < n; i++) {
    // نغمة هادئة متغيرة — يكفي أن يكون صوتًا قابلًا لفك الترميز (stub لا يسمع)
    const v = Math.round(9000 * Math.sin((2 * Math.PI * 220 * i) / rate) * (0.6 + 0.4 * Math.sin((2 * Math.PI * 2 * i) / rate)));
    data.writeInt16LE(v, i * 2);
  }
  const hdr = Buffer.alloc(44);
  hdr.write("RIFF", 0); hdr.writeUInt32LE(36 + data.length, 4); hdr.write("WAVE", 8);
  hdr.write("fmt ", 12); hdr.writeUInt32LE(16, 16); hdr.writeUInt16LE(1, 20);
  hdr.writeUInt16LE(1, 22); hdr.writeUInt32LE(rate, 24); hdr.writeUInt32LE(rate * 2, 28);
  hdr.writeUInt16LE(2, 32); hdr.writeUInt16LE(16, 34);
  hdr.write("data", 36); hdr.writeUInt32LE(data.length, 40);
  return Buffer.concat([hdr, data]);
}

(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, "..", "server"),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "m1-e2e-secret" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();

  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  try {
    // ===== أ) نقل نموذج ASR داخل Service Worker — كاش أولًا ثم أوفلاين حقيقي =====
    await page.goto(BASE + "/");
    await page.waitForFunction(() => !!(navigator.serviceWorker && navigator.serviceWorker.controller), null, { timeout: 15000 });
    const first = await page.evaluate(() => new Promise((resolve) => {
      const ch = new MessageChannel();
      ch.port1.onmessage = (e) => resolve(e.data);
      navigator.serviceWorker.controller.postMessage(
        { t: "asr-fetch", id: 1, url: location.origin + "/manifest.json" }, [ch.port2]);
    }));
    if (!first || first.ok !== true || !first.bytes || first.cached !== false) {
      throw new Error("asr-fetch first load failed: " + JSON.stringify(first));
    }
    const second = await page.evaluate(() => new Promise((resolve) => {
      const ch = new MessageChannel();
      ch.port1.onmessage = (e) => resolve(e.data);
      navigator.serviceWorker.controller.postMessage(
        { t: "asr-fetch", id: 2, url: location.origin + "/manifest.json" }, [ch.port2]);
    }));
    if (!second || second.ok !== true || second.cached !== true) {
      throw new Error("asr-fetch cache-first failed: " + JSON.stringify(second));
    }
    await page.context().setOffline(true); // أوفلاين حقيقي — الكاش المخصص يكفي
    const offline = await page.evaluate(() => new Promise((resolve) => {
      const ch = new MessageChannel();
      ch.port1.onmessage = (e) => resolve(e.data);
      navigator.serviceWorker.controller.postMessage(
        { t: "asr-fetch", id: 3, url: location.origin + "/manifest.json" }, [ch.port2]);
    }));
    await page.context().setOffline(false);
    if (!offline || offline.ok !== true || offline.cached !== true) {
      throw new Error("asr-fetch offline-after-first-download failed: " + JSON.stringify(offline));
    }
    console.log("[م1] أ) نقل ASR: أول تنزيل شبكي ثم كاش ثم أوفلاين كامل ✓ (bytes=" + first.bytes + ")");

    // ===== ب) التحكم الإيجابي لسجل الإيقاف الموحد داخل متصفح حقيقي =====
    await page.evaluate(() => {
      const B = window.YijBroadcast;
      if (!B) throw new Error("YijBroadcast not loaded");
      let { store, list } = B.createList(B.newStore(), "عملاء المتجر", 1000);
      store = B.addMember(store, list.id, "101", 1001).store;
      store = B.addMember(store, list.id, "102", 1002).store;
      const convs = [
        { id: "101", type: "dm", peerPublicKey: "PK101" },
        { id: "102", type: "dm", peerPublicKey: "PK102" },
      ];
      window.__m1 = { before: B.planSend(store, list.id, convs, 2000).targets.length };
      const applied = B.applyStopRequest(store, "102", 3000); // طلب {k:"bstop"} وصل عبر البث نفسه
      store = applied.store;
      const plan = B.planSend(store, list.id, convs, 3001);
      window.__m1.after = plan.targets.length;
      window.__m1.skipped = plan.skippedOptOut;
      window.__m1.readd = B.addMember(store, list.id, "102", 3002).reason;
      window.__m1.opted = B.isOptedOut(store, "102");
    });
    const m1 = await page.evaluate(() => window.__m1);
    if (m1.before !== 2 || m1.after !== 1 || m1.skipped !== 1 || m1.readd !== "optout" || m1.opted !== true) {
      throw new Error("broadcast stop positive control failed: " + JSON.stringify(m1));
    }
    console.log("[م1] ب) إيقاف البث: 2→1 مستهدفين فورًا وإعادة الإدراج ممنوعة ✓");

    // ===== ج) أداة قياس ADR-003 — بروتوكول كامل بمحرك حتمي stub ثم JSON =====
    const wavPath = path.join(TMP, "clip1.wav");
    fs.writeFileSync(wavPath, makeWav(1.2));
    await page.goto("file://" + path.join(__dirname, "..", "tools", "asr-harness.html"));
    await page.waitForFunction(() => !!(window.YijAsrLocal && window.YijAsrLocal.createPipeline), null, { timeout: 15000 });
    // الموافقة الصريحة أولًا — المحرك لا يُلحق إلا بضغطة الموافقة (سير المستخدم الصحيح)
    await page.click("#dl-btn");
    await page.waitForFunction(() => document.querySelector("#dl-state").textContent.includes("stub"), null, { timeout: 15000 });
    await page.setInputFiles("#clip-file", wavPath);
    await page.waitForFunction(() => document.querySelector("#run-btn") && !document.querySelector("#run-btn").disabled, null, { timeout: 15000 });
    await page.click("#run-btn");
    await page.waitForFunction(() => {
      const el = document.querySelector("#run-state");
      return el && (el.textContent.includes("اكتمل") || el.textContent.includes("فشل"));
    }, null, { timeout: 30000 });
    const runState = await page.textContent("#run-state");
    if (!runState.includes("اكتمل")) throw new Error("harness run failed: " + runState);
    const json = JSON.parse(await page.textContent("#json-out"));
    if (!json || json.protocol !== "ADR-003" || !json.summary || json.summary.clips !== 1
        || typeof json.summary.maxRtf !== "number" || json.thresholds.rtLimit !== 2.5) {
      throw new Error("harness JSON shape wrong: " + JSON.stringify(json && json.summary));
    }
    if (!json.runs[0].hyp.includes("[stub]")) throw new Error("stub engine output missing");
    console.log("[م1] ج) harness: بروتوكول ADR-003 كامل بمحرك حتمي وJSON مُصدَّر ✓ (rtf=" + json.summary.maxRtf + ")");

    await browser.close();
    console.log("[م1] E2E للمرحلة 1: كل المقاطع الثلاثة خضراء ✓");
  } catch (e) {
    console.error("[م1] FAIL:", e && e.message);
    try { await browser.close(); } catch { /* */ }
    // مراجعة 2026-12 (v4-ط14): exitCode لا exit — كان process.exit يتجاوز finally
    // فيترك عملية خادم يتيمة ومجلدًا مؤقتًا بلا تنظيف
    process.exitCode = 1;
  } finally {
    cleanup();
  }
})();
