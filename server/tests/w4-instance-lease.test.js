"use strict";
/* ============================================================
   KWAEN-4 W4 (P1-11 / OP-013): عقد إيجار النسخة الواحدة.
   يثبت: نسخة ثانية على نفس القاعدة تُرفض برسالة واضحة (exit 78)،
   الإيجار المنتهي قابل لل takeover (انهيار لا يحبس)، التحرير عند
   SIGTERM يعيد الإقلاع فورًا، وغياب المتغير = السلوك القديم (opt-in).
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { DatabaseSync } = require("node:sqlite");

const { acquireInstanceLease, _clearLeaseForTests, LEASE_KEY } = require("../instance-lease.js");

// ---------- الجزء 1: وحدة الوحدة على قاعدة مؤقتة ----------

function freshDb() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-lease-unit-"));
  const db = new DatabaseSync(path.join(dir, "lease.db"));
  db.exec("CREATE TABLE IF NOT EXISTS db_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)");
  return { db, dir };
}

test("W4-إيجار/وحدة: الالتقاط أولًا ينجح والثاني يُرفض بحامل معلوم", () => {
  const { db, dir } = freshDb();
  try {
    const a = acquireInstanceLease({ db, ttlMs: 60000, ownerId: "alpha" });
    assert.equal(a.ok, true);
    assert.ok(a.heartbeatStart && a.release, "عقد الإيجار كامل");
    const b = acquireInstanceLease({ db, ttlMs: 60000, ownerId: "beta" });
    assert.equal(b.ok, false, "النسخة الثانية تُرفض");
    assert.equal(b.reason, "lease held");
    assert.equal(b.holder.owner, "alpha", "حامل الإيجار معلوم في الرسالة");
    a.release();
    const c = acquireInstanceLease({ db, ttlMs: 60000, ownerId: "beta" });
    assert.equal(c.ok, true, "بعد التحرير النظيف يُلتقط من جديد");
    c.release();
  } finally { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* */ } }
});

test("W4-إيجار/وحدة: الإيجار المنتهي قابل للاستحواذ — الانهيار لا يحبس", () => {
  const { db, dir } = freshDb();
  try {
    const past = Date.now() - 1000;
    db.prepare("INSERT INTO db_meta (key, value) VALUES (?, ?)").run(LEASE_KEY, JSON.stringify({ owner: "dead", pid: 1, expires_at: past }));
    const a = acquireInstanceLease({ db, ttlMs: 60000, ownerId: "heir" });
    assert.equal(a.ok, true, "الاستحواذ على إيجار ميت مشروع");
    a.release();
  } finally { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* */ } }
});

test("W4-إيجار/وحدة: مقبض قاعدة مفقود يُرفض بلا استثناء", () => {
  const r = acquireInstanceLease({ db: null });
  assert.equal(r.ok, false);
  assert.equal(acquireInstanceLease({ db: { prepare: 42 } }).ok, false);
});

// ---------- الجزء 2: تكامل على خادم حي ----------

const PORT_A = 3400, PORT_B = 3401, PORT_C = 3402;
const SERVER = path.join(__dirname, "..", "server.js");
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-lease-int-"));
let childA = null, childC = null, logsA = "";
const deadLogs = { b: "", c: "" };

function wait(ms) { return new Promise((r) => setTimeout(r, ms)); }
async function waitHealth(port, logsRef) {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(`http://127.0.0.1:${port}/health`); if (r.ok) return; } catch { /* */ }
    await wait(100);
  }
  throw new Error(`server ${port} did not start\n` + logsRef);
}
function spawnServer(port, extraEnv, logsRef) {
  const child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(port), DATA_DIR: TMP, JWT_SECRET: "w4-lease-secret", AGENTS_ENABLED: "0", ...extraEnv },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logsRef.current += d; });
  child.stderr.on("data", (d) => { logsRef.current += d; });
  return child;
}

before(async () => {
  childA = spawnServer(PORT_A, { YIJEEB_INSTANCE_LEASE: "1" }, { get current() { return logsA; }, set current(v) { logsA = v; } });
  // ملاحظة: مرجع بسيط — نجمّع السجلات في متغير حي
  await waitHealth(PORT_A, { get toString() { return logsA; } });
});

after(async () => {
  if (childA) childA.kill("SIGKILL");
  if (childC) childC.kill("SIGKILL");
  await wait(300);
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

test("W4-إيجار/تكامل: نسخة ثانية بنفس القاعدة تُرفض exit 78 برسالة عربية واضحة", async () => {
  const out = { current: "" };
  const b = spawnServer(PORT_B, { YIJEEB_INSTANCE_LEASE: "1" }, out);
  const exit = await new Promise((res) => b.once("exit", (code, sig) => res({ code, sig })));
  assert.equal(exit.code, 78, "رمز الخروج 78 (EX_CONFIG) — رفض إقلاع مقصود");
  assert.ok(out.current.includes("رفض الإقلاع"), "رسالة عربية واضحة في السجل");
  assert.ok(out.current.includes("instance-lease"), "مصدر الرفض معلوم");
});

test("W4-إيجار/تكامل: بلا المتغير السلوك القديم — نسختان تعملان (opt-in موثق)", async () => {
  const out = { current: "" };
  childC = spawnServer(PORT_C, {}, out);
  await waitHealth(PORT_C, out);
  // نسخة ثانية بلا متغير أيضًا — ترفض؟ لا: السلوك الافتراضي محفوظ بلا حارس
  const out2 = { current: "" };
  const d = spawnServer(3403, {}, out2);
  const ok = await new Promise((res) => {
    const t = setTimeout(() => res(false), 6000);
    d.on("exit", () => { clearTimeout(t); res(false); });
    fetch("http://127.0.0.1:3403/health").then((r) => { if (r.ok) { clearTimeout(t); res(true); } }).catch(() => {});
    const poll = setInterval(() => { fetch("http://127.0.0.1:3403/health").then((r) => { if (r.ok) { clearTimeout(t); clearInterval(poll); res(true); } }).catch(() => {}); }, 200);
    setTimeout(() => { clearInterval(poll); }, 6500);
  });
  d.kill("SIGKILL");
  assert.equal(ok, true, "النسخة بلا YIJEEB_INSTANCE_LEASE تقبل الإقلاع كالسابق");
});

test("W4-إيجار/تكامل: SIGTERM يحرر الإيجار — النسخة الثانية تقبل فورًا بعده", async () => {
  // إيقاف A نظيفًا (graceful shutdown يشمل release)
  const exitA = await new Promise((res) => {
    childA.once("exit", (code) => res(code));
    childA.kill("SIGTERM");
    setTimeout(() => res(null), 10000);
  });
  assert.notEqual(exitA, null, "A انتهى نظيفًا");
  await wait(500);
  const out = { current: "" };
  const e = spawnServer(3404, { YIJEEB_INSTANCE_LEASE: "1" }, out);
  const started = await new Promise((res) => {
    const poll = setInterval(() => { fetch("http://127.0.0.1:3404/health").then((r) => { if (r.ok) { clearInterval(poll); res(true); } }).catch(() => {}); }, 200);
    setTimeout(() => { clearInterval(poll); res(false); }, 8000);
  });
  e.kill("SIGKILL");
  assert.equal(started, true, "الإيجار تحرر عند SIGTERM — إعادة الإقلاع الفوري تعمل");
});
