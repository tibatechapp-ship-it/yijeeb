"use strict";
/* ============================================================
   KWAEN-4 W4 (P0-9 / OP-002): عقد رفض الإقلاع بلا قرص مثبت.
   YIJEEB_REQUIRE_PERSISTENT_DISK=1 + غياب العلامة ⇒ رفض صريح برسالة
   تفسر الخسارة والعلاج؛ بوضع العلامة ⇒ إقلاع طبيعي. السلوك الافتراضي
   (بلا المتغير) يبقى كما هو حرفيًا.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const SERVER = path.join(__dirname, "..", "server.js");

function wait(ms) { return new Promise((r) => setTimeout(r, ms)); }

test("W4-قرص: بلا علامة ⇒ رفض exit 78 برسالة تفسر الخطر والعلاج", async () => {
  const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-disk-no-marker-"));
  const out = { current: "" };
  const child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: "3410", DATA_DIR: TMP, JWT_SECRET: "w4-disk-secret", AGENTS_ENABLED: "0", YIJEEB_REQUIRE_PERSISTENT_DISK: "1" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { out.current += d; });
  child.stderr.on("data", (d) => { out.current += d; });
  const exit = await new Promise((res) => child.once("exit", (code) => res(code)));
  assert.equal(exit, 78, "رفض إقلاع مقصود");
  assert.ok(out.current.includes("persistent disk marker missing"), "سبب الرفض معلوم");
  assert.ok(out.current.includes(".yijeeb-persistent-disk"), "العلاج موثق في الرسالة نفسها");
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("W4-قرص: بوضع العلامة ⇒ إقلاع طبيعي كامل", async () => {
  const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-disk-marker-"));
  fs.writeFileSync(path.join(TMP, ".yijeeb-persistent-disk"), "");
  const child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: "3411", DATA_DIR: TMP, JWT_SECRET: "w4-disk-secret2", AGENTS_ENABLED: "0", YIJEEB_REQUIRE_PERSISTENT_DISK: "1" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let started = false;
  const poll = setInterval(() => {
    fetch("http://127.0.0.1:3411/health").then((r) => { if (r.ok) { started = true; } }).catch(() => {});
  }, 200);
  await wait(8000);
  clearInterval(poll);
  child.kill("SIGKILL");
  assert.equal(started, true, "العلامة موجودة — الإقلاع يعمل كالسابق");
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("W4-قرص: بلا المتغير ⇒ السلوك الافتراضي محفوظ (بلا حارس)", async () => {
  const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-disk-default-"));
  const child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: "3412", DATA_DIR: TMP, JWT_SECRET: "w4-disk-secret3", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let started = false;
  const poll = setInterval(() => {
    fetch("http://127.0.0.1:3412/health").then((r) => { if (r.ok) { started = true; } }).catch(() => {});
  }, 200);
  await wait(8000);
  clearInterval(poll);
  child.kill("SIGKILL");
  assert.equal(started, true, "بلا opt-in لا تغيير في سلوك الإقلاع");
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});
