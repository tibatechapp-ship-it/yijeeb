"use strict";
/* ============================================================
   تدقيق التقرير الخارجي — نتائج P0 للمصادقة:
   1) verifyTotp يرفض كل إدخال غير مطابق لستة أرقام حصرًا — كان
      padEnd(6, "0") يحوّل رمزًا أقصر إلى رمز مختلف بإلحاق أصفار
      بدل رفضه (فجوة تحقق إدخال).
   2) مسار /2fa/verify (التفعيل) يخضع لحارس المحاولات لكل حساب
      — كان بلا حارس بينما login و/2fa/disable يحرسانهما.
   ============================================================ */
const test = require("node:test");
const { validPubKey } = require("./helpers/valid-key");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");

/* ---------- 1) وحدة verifyTotp مباشرة (بلا خادم حي) ---------- */
// TOTP محلي — نفس خوارزمية auth.js بالضبط (HMAC-SHA1، قطع ديناميكي، mod 10^6)
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32dec(s) {
  const x = String(s).replace(/=+$/, "").toUpperCase().replace(/\s/g, "");
  let bits = 0, val = 0; const out = [];
  for (const c of x) {
    const i = B32.indexOf(c);
    if (i < 0) throw new Error("bad b32");
    val = (val << 5) | i; bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function hotp(secretBase32, counter) {
  const key = b32dec(secretBase32);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac("sha1", key).update(buf).digest();
  const o = h[h.length - 1] & 0x0f;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}
const totpNow = (s) => hotp(s, Math.floor(Date.now() / 30000));

// W7 (درس المراجعة الشاملة 2026-12-22): هذا الملف الوحيد الباقي الذي يحمّل auth.js
// داخل العملية بلا عزل — auth.js يفتح db.js عند التحميل، وغياب DATA_DIR يجعله يلتقط
// أي قاعدة متبقية في مجلد data الافتراضي من تشغيل سابق (فسدّ 25 إخفاقًا يوم المراجعة).
// عزل إلزامي قبل التحميل، كما في باقي الملفات الثمانية المعزولة.
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-totp-hard-iso-"));

const auth = require("../auth");
const SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // RFC 4226 سر الاختبار

test("verifyTotp: رمز صحيح ستة أرقام يُقبل داخل نافذة واسعة", () => {
  const c = Math.floor(Date.now() / 30000);
  assert.equal(auth.verifyTotp(SECRET, hotp(SECRET, c), 5), true);
});

test("verifyTotp: بادئة خماسية من رمز حقيقي منتهٍ بـ0 تُرفض (انحدار padEnd)", () => {
  // كان: String("12345").padEnd(6, "0") → "123450" قد يطابق رمزًا حقيقيًا.
  // نبحث ضمن نافذة واسعة عن رمز حقيقي ينتهي بـ0 ثم نتحقق أن باديته الخماسية تُرفض.
  const c = Math.floor(Date.now() / 30000);
  let found = null;
  for (let i = -600; i <= 600 && !found; i++) {
    const code = hotp(SECRET, c + i);
    if (code.endsWith("0")) found = { code, prefix: code.slice(0, 5) };
  }
  assert.ok(found, "رمز منتهٍ بـ0 موجود ضمن 1201 عدادًا");
  assert.equal(auth.verifyTotp(SECRET, found.prefix, 600), false, "البادئة الخماسية تُرفض رغم أن padEnd كان يقبلها");
  assert.equal(auth.verifyTotp(SECRET, found.code, 600), true, "الرمز الكامل نفسه يُقبل");
});

test("verifyTotp: الأطوال والصيغ غير المطابقة تُرفض كلها", () => {
  const c = Math.floor(Date.now() / 30000);
  const real = hotp(SECRET, c);
  assert.equal(auth.verifyTotp(SECRET, real.slice(0, 5), 5), false, "خمسة أرقام");
  assert.equal(auth.verifyTotp(SECRET, real + "9", 5), false, "سبعة أرقام");
  assert.equal(auth.verifyTotp(SECRET, "", 5), false, "فارغ");
  assert.equal(auth.verifyTotp(SECRET, null, 5), false, "null");
  assert.equal(auth.verifyTotp(SECRET, "abcdef", 5), false, "غير رقمي");
  assert.equal(auth.verifyTotp(SECRET, "12 34 5", 5), false, "مسافات → أربع أرقام بعد التنظيف");
  assert.equal(auth.verifyTotp(SECRET, "١٢٣٤٥٦", 5), false, "أرقام عربية-هندية");
});

/* ---------- 2) حارس المحاولات على /2fa/verify (خادم حي) ---------- */
const PORT = 3292;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-totp-hard-"));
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
  const data = await r.json().catch(() => ({}));
  return { status: r.status, data };
}

const validKey = () => validPubKey(); // مفتاح جديد لكل حساب — الخادم يرفض تكرار المفتاح العام

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "totp-hardening-secret-123", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
});

after(async () => {
  try { if (child) { child.kill(); await new Promise((r) => { child.on("exit", r); setTimeout(r, 1500); }); } } catch { /* */ }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("حارس /2fa/verify: خمس محاولات خاطئة → 429 حتى برمز صحيح", async () => {
  const reg = await api("/api/auth/register", { body: { username: "totp_hard_a" + crypto.randomBytes(2).toString("hex"), password: "secret123", publicKey: validKey() } });
  assert.equal(reg.status, 200, JSON.stringify(reg.data));
  const token = reg.data.token;
  const st0 = await api("/api/auth/2fa/setup", { token, body: { password: "secret123" } }); // v4-ع2: التفعيل بكلمة مرور
  assert.equal(st0.status, 200);
  const secret = st0.data.secret;

  const wrong = ["000001", "000002", "000003", "000004", "000005"];
  const statuses = [];
  for (const code of wrong) {
    const r = await api("/api/auth/2fa/verify", { token, body: { code } });
    statuses.push(r.status);
  }
  assert.deepEqual(statuses, [401, 401, 401, 401, 401], "كل المحاولات الخمس الخاطئة تُرفض 401");
  // المحاولة السادسة — حتى بالرمز الصحيح — محجوبة بحارس الحساب
  const blocked = await api("/api/auth/2fa/verify", { token, body: { code: totpNow(secret) } });
  assert.equal(blocked.status, 429);
  assert.equal(blocked.data.error, "too many 2fa attempts");
  // رمز غير مطابق للصيغة أثناء الحجب → 429 أيضًا (الحارس قبل أي تحقق)
  const badDuring = await api("/api/auth/2fa/verify", { token, body: { code: "12" } });
  assert.equal(badDuring.status, 429, "الحجب يسوق قبل أي تحقق — لا محاولات جديدة أثناءه");
});

test("الصيغ غير المطابقة ترفض 401 ولا تحجب الحساب — الرمز الصحيح يفعّل بعدها", async () => {
  const reg = await api("/api/auth/register", { body: { username: "totp_hard_b" + crypto.randomBytes(2).toString("hex"), password: "secret123", publicKey: validKey() } });
  assert.equal(reg.status, 200, "التسجيل: " + JSON.stringify(reg.data));
  const token = reg.data.token;
  const st0 = await api("/api/auth/2fa/setup", { token, body: { password: "secret123" } });
  assert.equal(st0.status, 200, "الإعداد: " + JSON.stringify(st0.data));
  const secret = st0.data.secret;

  const r5 = await api("/api/auth/2fa/verify", { token, body: { code: "12345" } });
  const r7 = await api("/api/auth/2fa/verify", { token, body: { code: "1234567" } });
  const rHex = await api("/api/auth/2fa/verify", { token, body: { code: "abcdef" } });
  assert.equal(r5.status, 401);
  assert.equal(r7.status, 401);
  assert.equal(rHex.status, 401);
  // ثلاث محاولات فاشلة فقط استُهلكت من الحارس (حد 5) — الرمز الصحيح يفعّل
  const en = await api("/api/auth/2fa/verify", { token, body: { code: totpNow(secret) } });
  assert.equal(en.status, 200, "الرموز غير المطابقة رُفضت بلا حجب خاطئ والرمز الصحيح يفعّل");
  assert.ok(Array.isArray(en.data.recovery_codes), "التفعيل كامل مع رموز الاستعادة");
});
