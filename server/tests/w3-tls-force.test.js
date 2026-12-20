"use strict";
/* ============================================================
   W3: بوابة TLS الإلزامية YIJEEB_FORCE_TLS=1 (OP-005) — على HTTP حقيقي:
   1) مفعّلة: طلب http يُعاد توجيهه 308 إلى https مع الحفاظ على المسار.
   2) مفعّلة + x-forwarded-proto=https (وكيل موثق): الإجابة تمر + HSTS مضبوط.
   3) معطلة افتراضيًا: لا توجيه ولا HSTS — السلوك القديم سليم.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const SERVER = path.join(__dirname, "..", "server.js");

function startServer(port, extraEnv) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-tls-"));
  const child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(port), DATA_DIR: tmp, JWT_SECRET: "tls-test-secret", AGENTS_ENABLED: "0", ...extraEnv },
    stdio: ["ignore", "pipe", "pipe"],
  });
  return { child, tmp, logs: "" };
}

async function waitHealth(base, logsBox) {
  for (let i = 0; i < 80; i++) {
    try {
      const r = await fetch(base + "/health", { redirect: "manual" });
      if (r.ok || r.status === 308) return;
    } catch { /* لم يبدأ بعد */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("server did not start\n" + logsBox.logs);
}

test("YIJEEB_FORCE_TLS=1: توجيه 308 للمسار كاملًا + HSTS عبر وكيل https موثق", async () => {
  const box = startServer(3273, { YIJEEB_FORCE_TLS: "1", TRUST_PROXY: "1" });
  const base = "http://127.0.0.1:3273";
  try {
    box.child.stdout.on("data", (d) => { box.logs += d; });
    box.child.stderr.on("data", (d) => { box.logs += d; });
    await waitHealth(base, box);
    const r1 = await fetch(base + "/api/auth/me?x=1", { redirect: "manual" });
    assert.equal(r1.status, 308, "توجيه دائم يحفظ الطريقة");
    assert.equal(r1.headers.get("location"), "https://127.0.0.1:3273/api/auth/me?x=1", "المسار والاستعلام محفوظان");
    const r2 = await fetch(base + "/health", { headers: { "x-forwarded-proto": "https" }, redirect: "manual" });
    assert.equal(r2.status, 200, "الوكيل الموثق يمر بلا توجيه");
    assert.equal(r2.headers.get("strict-transport-security"), "max-age=31536000; includeSubDomains", "HSTS مضبوط");
  } finally {
    try { box.child.kill("SIGTERM"); } catch { /* */ }
    await new Promise((r) => setTimeout(r, 200));
    try { fs.rmSync(box.tmp, { recursive: true, force: true }); } catch { /* */ }
  }
});

test("افتراضيًا (بلا العلم): لا توجيه ولا HSTS — سلوك قديم سليم", async () => {
  const box = startServer(3274, {});
  const base = "http://127.0.0.1:3274";
  try {
    box.child.stdout.on("data", (d) => { box.logs += d; });
    box.child.stderr.on("data", (d) => { box.logs += d; });
    await waitHealth(base, box);
    const r = await fetch(base + "/health", { redirect: "manual" });
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("strict-transport-security"), null, "بلا HSTS افتراضيًا");
  } finally {
    try { box.child.kill("SIGTERM"); } catch { /* */ }
    await new Promise((r) => setTimeout(r, 200));
    try { fs.rmSync(box.tmp, { recursive: true, force: true }); } catch { /* */ }
  }
});
