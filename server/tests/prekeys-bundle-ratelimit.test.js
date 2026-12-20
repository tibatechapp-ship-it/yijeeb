"use strict";
/* ============================================================
   KWAEN-4 (BK-008): حد معدل /api/prekeys/bundle — كان الاستهلاك
   بلا حد مخصص: كل نداء يستهلك OPK واحدًا من ذخيرة الطرف الآخر
   (سقف 80)، والاستنزاف المتعمد يمنع بدء جلسات X3DH جديدة معه
   حتى الرفع التالي. الاختبار: تجاوز 120/د لكل IP → 429.
   (ملف مفقود من فرع kwaen4 المعلّق رغم إشارة package.json إليه)
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { generateKeyPairSync, randomBytes } = require("crypto");

const PORT = 3276;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-bundle-ratelimit-"));
const SERVER = path.join(__dirname, "..", "server.js");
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
async function api(p, { method = "POST", token = null, body = null } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const r = await fetch(BASE + p, { method, headers, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, data: await r.json().catch(() => ({})) };
}
function genPubB64() {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const der = publicKey.export({ type: "spki", format: "der" });
  return der.subarray(der.length - 65).toString("base64");
}

let callerToken = "", targetToken = "", targetUsername = "", targetPk = "";

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "bundle-rl-secret", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
  const cu = "cr" + randomBytes(3).toString("hex");
  const tu = "tg" + randomBytes(3).toString("hex");
  const c = await api("/api/auth/register", { body: { username: cu, password: "Passw0rd!bundle", publicKey: genPubB64() } });
  const t = await api("/api/auth/register", { body: { username: tu, password: "Passw0rd!bundle", publicKey: genPubB64() } });
  assert.equal(c.status, 200, JSON.stringify(c.data));
  assert.equal(t.status, 200, JSON.stringify(t.data));
  callerToken = c.data.access_token ?? c.data.token;
  targetToken = t.data.access_token ?? t.data.token;
  targetUsername = tu;
  // المفتاح العام للهدف عبر بوابة المستخدمين — bundle يبحث بالمفتاح لا بالاسم
  const up = await api(`/api/auth/users/${encodeURIComponent(tu)}`, { token: callerToken, method: "GET" });
  assert.equal(up.status, 200, JSON.stringify(up.data));
  targetPk = up.data.user.public_key;
});

after(async () => {
  if (child) { child.kill("SIGKILL"); await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("الأولى عبر bundle تنجح (البوابة تعمل قبل الحد)", async () => {
  const r = await api(`/api/prekeys/bundle?pk=${encodeURIComponent(targetPk)}`, { token: callerToken, method: "GET" });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  // الهدف الجديد بلا prekeys مرفوعة → {exists:false} مشروع؛ المهم أن البوابة تنجح قبل الحد
  assert.ok(typeof r.data.exists === "boolean", "شكل bundle غير متوقع: " + JSON.stringify(Object.keys(r.data)));
});

test("تجاوز 120 نداء/دقيقة → 429 (لا استنزاف OPK مفتوح)", async () => {
  let got429 = false;
  for (let i = 0; i < 130; i++) {
    const r = await api(`/api/prekeys/bundle?pk=${encodeURIComponent(targetPk)}`, { token: callerToken, method: "GET" });
    if (r.status === 429) { got429 = true; break; }
    assert.ok([200, 404, 429].includes(r.status), "حالة غير متوقعة " + r.status);
  }
  assert.ok(got429, "لم يظهر 429 بعد 130 نداءً — حد bundle غير مثبت أو غير مركّب");
});
