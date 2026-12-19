"use strict";
/* ============================================================
   ADR-012 — تدوير سر توقيع JWT بلا مطاردة الجلسات (نمط السرّين):
   1) رموز الوصول تحمل kid مشتقًا من السر (SHA-256 ← base64url 8 محارف)
      — الترويسة توجه التحقق ولا تكشف أي سر.
   2) السر السابق (JWT_SECRET_PREVIOUS) يتحقق خلال نافذة السماح فقط —
      رموز ما قبل التدوير تبقى حية (بلا kid أو بـkid السابق) ولا يُجبر
      أحد على الدخول مجددًا أثناء التدوير.
   3) ما بعد انتهاء النافذة: رمز السر السابق يُرفض 401 والجديد يعمل.
   4) سر غريب لا ينفعه kid مزوّر — التوجيه إلى المرشح لا يخلق ثقة.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const { validPubKey } = require("./helpers/valid-key");

const NEW_SECRET = "rot-new-secret-0123456789abcdef";
const OLD_SECRET = "rot-old-secret-0123456789abcdef";
const FOREIGN_SECRET = "foreign-secret-0123456789abcdef";
const SERVER = path.join(__dirname, "..", "server.js");
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-rotation-test-"));
const PORT = 3287;
const PORT2 = 3288;
const BASE = `http://127.0.0.1:${PORT}`;
const kidOf = (s) => crypto.createHash("sha256").update(String(s)).digest("base64url").slice(0, 8);
let child = null;
let logs = "";

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitHealth(base, getLogs) {
  for (let i = 0; i < 80; i++) {
    try {
      const r = await fetch(base + "/health");
      if (r.ok) return;
    } catch { /* لم يبدأ بعد */ }
    await wait(100);
  }
  throw new Error("server did not start\n" + getLogs());
}

async function api(base, p, { method = "POST", token = null, body = null } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const r = await fetch(base + p, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const data = await r.json().catch(() => ({}));
  return { status: r.status, data };
}

let seq = 0;
function uname() { return "rot_adr12_" + (++seq) + "_" + Math.random().toString(36).slice(2, 8); }

async function registerUser(base, username, password) {
  const r = await api(base, "/api/auth/register", {
    body: { username, password, publicKey: validPubKey(), locale: "ar" },
  });
  assert.equal(r.status, 200, `تسجيل ${username}\n`);
  return r.data;
}

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: {
      ...process.env, PORT: String(PORT), DATA_DIR: TMP,
      JWT_SECRET: NEW_SECRET, JWT_SECRET_PREVIOUS: OLD_SECRET, JWT_PREVIOUS_TTL: "60s",
      AGENTS_ENABLED: "0",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth(BASE, () => logs);
});

after(async () => {
  if (child) { try { child.kill("SIGTERM"); } catch { /* */ } await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("توكن الوصول يحمل kid مشتقًا من السر الحالي — والمصادقة تعمل", async () => {
  const { token, user } = await registerUser(BASE, uname(), "pass-adr12-1");
  const d = jwt.decode(token, { complete: true });
  assert.equal(d.header.alg, "HS256", "الخوارزمية HS256 حصرًا");
  assert.equal(d.header.kid, kidOf(NEW_SECRET), "kid = 8 محارف base64url من هشاش السر الحالي");
  const me = await api(BASE, "/api/auth/me", { method: "GET", token });
  assert.equal(me.status, 200, "الوصول يعمل");
  assert.ok(user && user.id);
});

test("خلال نافذة السماح: رمز موقّع بالسر السابق (بلا kid) يُقبل — بلا خروج جماعي", async () => {
  const u = uname();
  const { user } = await registerUser(BASE, u, "pass-adr12-2");
  // رمز ما قبل التدوير: بلا kid — يُجرَّب بالسرين بالترتيب فينجح على السابق
  const legacy = jwt.sign(
    { sub: user.id, username: u, tv: user.token_version || 0 },
    OLD_SECRET, { expiresIn: "15m" },
  );
  const me = await api(BASE, "/api/auth/me", { method: "GET", token: legacy });
  assert.equal(me.status, 200, "رمز القديم يعمل خلال النافذة");
});

test("رمز السر السابق بعلامة kid السابق الصحيحة يُقبل أيضًا خلال النافذة", async () => {
  const u = uname();
  const { user } = await registerUser(BASE, u, "pass-adr12-3");
  const oldKid = jwt.sign(
    { sub: user.id, username: u, tv: user.token_version || 0 },
    OLD_SECRET, { expiresIn: "15m", keyid: kidOf(OLD_SECRET) },
  );
  const me = await api(BASE, "/api/auth/me", { method: "GET", token: oldKid });
  assert.equal(me.status, 200, "التوجيه بـkid إلى السابق ينجح خلال النافذة");
});

test("سر غريب بkid مزوّر يُرفض — التوجيه لا يخلق ثقة", async () => {
  const u = uname();
  const { user } = await registerUser(BASE, u, "pass-adr12-4");
  const forged = jwt.sign(
    { sub: user.id, username: u, tv: user.token_version || 0 },
    FOREIGN_SECRET, { expiresIn: "15m", keyid: kidOf(OLD_SECRET) },
  );
  const me = await api(BASE, "/api/auth/me", { method: "GET", token: forged });
  assert.equal(me.status, 401, "kid الصحيح لا يعوّض توقيعًا بسر غريب");
});

test("ما بعد انتهاء النافذة: رمز السر السابق 401 والجديد يعمل", async () => {
  const port = PORT2;
  const base = `http://127.0.0.1:${port}`;
  const tmp2 = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-rotation-exp-"));
  let logs2 = "";
  let c2 = null;
  try {
    c2 = spawn(process.execPath, [SERVER], {
      cwd: path.join(__dirname, ".."),
      env: {
        ...process.env, PORT: String(port), DATA_DIR: tmp2,
        JWT_SECRET: NEW_SECRET, JWT_SECRET_PREVIOUS: OLD_SECRET, JWT_PREVIOUS_TTL: "1s",
        AGENTS_ENABLED: "0",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    c2.stdout.on("data", (d) => { logs2 += d; });
    c2.stderr.on("data", (d) => { logs2 += d; });
    await waitHealth(base, () => logs2);
    await wait(1300); // تجاوز نافذة الثانية الواحدة
    const u = uname();
    const { user } = await registerUser(base, u, "pass-adr12-5");
    const legacy = jwt.sign(
      { sub: user.id, username: u, tv: user.token_version || 0 },
      OLD_SECRET, { expiresIn: "15m" },
    );
    const me = await api(base, "/api/auth/me", { method: "GET", token: legacy });
    assert.equal(me.status, 401, "الرمز القديم رُفض بعد النافذة");
    const r = await api(base, "/api/auth/login", { body: { username: u, password: "pass-adr12-5" } });
    assert.equal(r.status, 200, "الدخول الجديد سليم");
    const me2 = await api(base, "/api/auth/me", { method: "GET", token: r.data.token });
    assert.equal(me2.status, 200, "رمز الجديد يعمل بعد انتهاء النافذة");
  } finally {
    if (c2) { try { c2.kill("SIGTERM"); } catch { /* */ } await wait(300); }
    try { fs.rmSync(tmp2, { recursive: true, force: true }); } catch { /* */ }
  }
});
