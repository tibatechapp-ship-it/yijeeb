"use strict";
/* ============================================================
   KWAEN-4 W4 (YJ4-003 / تصحيح BK-008): حارس استنزاف OPK.
   أثبت التحقق التكاملي السابق أن bundleLimiter (120/د لكل IP) لا يغلق
   السيناريو: مهاجم مصادق واحد استهلك 5/5 OPKs للضحية في ثوانٍ. العلاج
   نوافذ منزلقة ثلاث: (طالب،هدف) 3/س، الطالب 30/س، الهدف 120/يوم — وعند
   السقف تُعاد الحزمة بـSPK حصرًا مع opk_capped:true بلا استهلاك مفتاح.
   جزءان: وحدة الحارس (نوافذ زمنية بحقن الآن) + خادم حي (المسار الكامل).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { generateKeyPairSync, randomBytes } = require("crypto");
const Guard = require("../prekey-guard.js");
const C = require("../../app/crypto.js");

const H = 60 * 60 * 1000;

// ---------- الجزء 1: وحدة الحارس — نوافذ وسقوف (بلا خادم) ----------

test("W4-وحدة: زوج (طالب،هدف) 3/ساعة — الرابع يُرفض ثم يُسمح بعد انقضاء النافذة", () => {
  Guard._resetForTests();
  const t0 = 1_700_000_000_000;
  assert.equal(Guard.allowOpkIssue(11, 22, t0), true);
  assert.equal(Guard.allowOpkIssue(11, 22, t0 + 1), true);
  assert.equal(Guard.allowOpkIssue(11, 22, t0 + 2), true);
  assert.equal(Guard.allowOpkIssue(11, 22, t0 + 3), false, "الرابع في نفس النافذة يُرفض");
  // الزوج يتحرر بعد ساعة كاملة من أول صلة
  assert.equal(Guard.allowOpkIssue(11, 22, t0 + H + 1), true);
});

test("W4-وحدة: سقف الطالب العام 30/ساعة عبر أهداف مختلفة — والهدف لا يتأثر به مقلوبًا", () => {
  Guard._resetForTests();
  const t0 = 1_700_000_000_000;
  let allowed = 0;
  for (let i = 0; i < 40; i++) {
    if (Guard.allowOpkIssue(77, 1000 + i, t0 + i)) allowed++;
  }
  assert.equal(allowed, Guard.PER_REQUESTER_MAX, "الطالب ينفد عند 30 مهما تنوعت الأهداف");
  // هدف آخر يقدر يصدر لو طالبَه طالب آخر لم يستنفد سقفه
  assert.equal(Guard.allowOpkIssue(78, 1000, t0 + 1), true, "الهدف 1000 ما زال يملك سقفه اليومي");
});

test("W4-وحدة: سقف الهدف اليومي 120 — الرفض عند التجاوز مهما تنوع الطلاب", () => {
  Guard._resetForTests();
  const t0 = 1_700_000_000_000;
  let allowed = 0;
  for (let i = 0; i < 125; i++) {
    if (Guard.allowOpkIssue(2000 + i, 9999, t0 + (i % 25) * 60_000)) allowed++;
  }
  assert.equal(allowed, Guard.PER_TARGET_MAX, "الهدف ينفد عند 120/يوم");
  // منع الاستنزاف لا يمنع الاستخدام الطبيعي: بعد يوم جديد تُفتح النافذة
  assert.equal(Guard.allowOpkIssue(2000, 9999, t0 + 24 * H + 1), true);
});

test("W4-وحدة: مدخلات غير سليمة تُرفض بلا أثر في النوافذ", () => {
  Guard._resetForTests();
  assert.equal(Guard.allowOpkIssue("x", "y", NaN), false);
  assert.equal(Guard.allowOpkIssue("x", "y", 0), false);
  assert.equal(Guard.allowOpkIssue("", "y", Date.now()), false, "معرف فارغ يُرفض");
});

// ---------- R-01 (مراجعة 2026-12-W4): تنظيف دوري + سقف fail-closed ----------

test("R-01-وحدة: التنظيف الدوري يخلي المفاتيح المنتهية تلقائيًا عند أول طلب لاحق", () => {
  Guard._resetForTests();
  const t0 = 1_700_000_000_000;
  for (let i = 1; i <= 50; i++) {
    assert.equal(Guard.allowOpkIssue(i, 100000 + i, t0), true);
  }
  assert.deepEqual(Guard._statsForTests(), { pairs: 50, requesters: 50, targets: 50 });
  // بعد يوم كامل +1ث: الطلب التالي يحفز sweep فيخلي كل النوافذ المنتهية ثم يسجل صلته الجديدة
  assert.equal(Guard.allowOpkIssue(9999, 8888, t0 + 24 * H + 1000), true);
  assert.deepEqual(Guard._statsForTests(), { pairs: 1, requesters: 1, targets: 1 },
    "الذاكرة تعود لحجم الاستخدام الفعلي — لا تراكم بلا سقف على المدى الطويل");
});

test("R-01-وحدة: سقف المفاتيح fail-closed — الجديد يُرفض والحي المتتبع يبقى يعمل", () => {
  Guard._resetForTests();
  const t0 = 1_700_000_000_000;
  const CAP = Guard.MAX_MAP_KEYS;
  // ملء الخرائط حتى السقف: طالب فريد لكل صلة (هدف فريد أيضًا لتفادي سقوف النوافذ)
  for (let i = 1; i <= CAP; i++) {
    Guard.allowOpkIssue(i, 5_000_000 + i, t0);
  }
  assert.equal(Guard._statsForTests().requesters, CAP, "الخريطة عند السقف بمفاتيح نشطة");
  // طالب جديد كليًا: fail-closed — بلا OPK (SPK متاح بروتوكوليًا)
  assert.equal(Guard.allowOpkIssue(CAP + 1, 9_000_001, t0 + 1), false,
    "سقف الأمان يرفض الجديد بدل نمو الذاكرة غير المحدود");
  assert.equal(Guard._statsForTests().requesters, CAP,
    "fail-closed لا يُسقط سجلات الضحايا الموجودين — لا إخلاء عشوائي");
  // طالب موجود حي ما زال يعمل ضمن سقفه — العقوبة للغير متتبعين حصرًا
  assert.equal(Guard.allowOpkIssue(1, 5_000_001, t0 + 2), true,
    "المفتاح المتتبع الحي لا يُعاقب بفعل السقف");
});

// ---------- الجزء 2: خادم حي — المسار الكامل عبر HTTP ----------

const PORT = 3397;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-w4-opk-guard-"));
const SERVER = path.join(__dirname, "..", "server.js");
let child = null;
let logs = "";
let childExitMsg = null; // رسالة موت الطفل — يمنع التكلم مع خادم يتيمة على نفس المنفذ

function wait(ms) { return new Promise((r) => setTimeout(r, ms)); }
async function waitHealth() {
  for (let i = 0; i < 80; i++) {
    if (childExitMsg) throw new Error("server child died: " + childExitMsg);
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

let attackerToken = "", victimToken = "", victimPk = "";

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "w4-opk-secret", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.on("exit", (c, sig) => { childExitMsg = "exit " + c + " " + sig; });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
  const au = "att" + randomBytes(3).toString("hex");
  const vu = "vic" + randomBytes(3).toString("hex");
  const a = await api("/api/auth/register", { body: { username: au, password: "Passw0rd!w4opk", publicKey: genPubB64() } });
  const v = await api("/api/auth/register", { body: { username: vu, password: "Passw0rd!w4opk", publicKey: genPubB64() } });
  assert.equal(a.status, 200, JSON.stringify(a.data));
  assert.equal(v.status, 200, JSON.stringify(v.data));
  attackerToken = a.data.access_token ?? a.data.token;
  victimToken = v.data.access_token ?? v.data.token;
  victimPk = v.data.user.public_key;

  // الضحية ترفع SPK موقعة + 5 OPKs عبر المسار الحقيقي
  const sg = await C.genEcdsaKeypair();
  const spk = await C.genKeypair();
  const sig = await C.signEcdsaRaw(sg.priv, Buffer.from(spk.publicKey, "base64"));
  const opks = [];
  for (let i = 0; i < 5; i++) opks.push(await C.genKeypair());
  const up = await api("/api/prekeys", {
    method: "POST",
    token: victimToken,
    body: {
      signing_pubkey: sg.pub,
      spk: { kid: "kid-spk-w4-1", spki: spk.publicKey, sig },
      opks: opks.map((k, i) => ({ kid: "kid-opk-w4-" + i, spki: k.publicKey })),
    },
  });
  assert.equal(up.status, 200, "رفع ذخيرة الضحية: " + JSON.stringify(up.data));
  assert.equal(up.data.unused_opks, 5, "الذخيرة الابتدائية 5");
});

after(async () => {
  if (child) { child.kill("SIGKILL"); await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("W4-تكامل: مهاجم بلا علاقة يجلب 6 مرات — 3 OPKs فقط ثم opk_capped والذخيرة تنجو", async () => {
  let issued = 0, cappedSeen = 0;
  for (let i = 0; i < 6; i++) {
    const r = await api("/api/prekeys/bundle?pk=" + encodeURIComponent(victimPk), { method: "GET", token: attackerToken });
    assert.equal(r.status, 200);
    assert.equal(r.data.exists, true, "الحزمة تبقى متاحة (SPK) في كل محاولة");
    assert.ok(r.data.spk && r.data.spk.spki, "SPK موجود حتى عند السقف — X3DH يعمل");
    if (r.data.opk) issued++;
    if (r.data.opk_capped === true) cappedSeen++;
  }
  assert.equal(issued, 3, "المهاجم حصل على 3 OPKs حصرًا (سقف الزوج 3/ساعة)");
  assert.equal(cappedSeen, 3, "الطلبات فوق السقف تعلن opk_capped:true صراحة");

  // ذخيرة الضحية نجوت: 5 - 3 = 2
  const self = await api("/api/prekeys/bundle?self=1", { method: "GET", token: victimToken });
  assert.equal(self.status, 200);
  assert.equal(self.data.unused_opks, 2, "ذخيرة الضحية لم تُستنزف (كانت 5 ثم صفر قبل الحارس)");

  // المسار الذاتي لا يستهلك ولا يتأثر بالحارس
  assert.equal(self.data.self, true);
});
