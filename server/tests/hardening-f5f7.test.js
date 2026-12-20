"use strict";
/* ============================================================
   اختبارات جولة التحصين الأمني الذاتية F5–F7 (مراجعة ما بعد الدمج):
   H1 — الخزنة المفعّلة لا تُفعَّل ثانيًا حتى وهي مقفلة (كان الاستبدال
        يُتلف كل البنود صامتًا — الآن false والبنود تنجو بعبارة الأصل).
   H2 — معرف المرفق hex-32 حصرًا قبل أي لمس للسجل أو القرص (اجتياز مسار).
   H3 — مجموعة تكرار WebXDC محدودة السقف: التكرار يُرفض، والسقف يُفرغ
        بأمان لأن تطبيقات الطرف الأول طيّة آخر-كتابة-يفوز، والقيمة الجديدة
        بعد التفريغ تُقبل.
   H4 — نقرة الإشعار تفتح مسارًا نسبيًا على الأصل نفسه حصرًا (تحقق مصدر
        sw.js حرفيًا — عامل الخدمة غير قابل للاختبار الوحدوي هنا).
   ============================================================ */
const { test, describe, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

// ===== H1: الخزنة =====
const V = require("../../app/vault.js");

describe("H1: الخزنة المفعّلة لا تُتلف بتفعيل ثانٍ", () => {
  test("enable فوق خزنة مفعّلة ومقفلة يُرفض والبنود تنجو بعبارة الأصل", async () => {
    V.setStorage(V.memoryAdapter());
    V.setClock(() => Date.now());
    assert.equal(await V.enable("pass-original-1"), true);
    await V.put("dr:precious", { secret: "قيمة ثمينة", n: 42 });
    V.lock(); // خزنة مفعّلة + مقفلة — الحالة التي كان الشرط القديم يثقبها
    assert.equal(await V.enable("pass-attacker-2"), false); // رفض — لا استبدال
    assert.equal(await V.unlock("pass-original-1"), true); // العبارة الأصلية صحيحة بعد
    assert.deepEqual(await V.get("dr:precious"), { secret: "قيمة ثمينة", n: 42 }); // البند نجا
    V.lock(); // إعادة الإغلاق لفحص عبارة "المهاجم" على خزنة مقفلة
    await assert.rejects(() => V.unlock("pass-attacker-2"), /bad passphrase/); // عبارة "المهاجم" لا تفتح شيئًا
  });

  test("تفعيل فوق خزنة مفعّلة ومفتوحة يظل مرفوضًا (السلوك القديم محفوظ)", async () => {
    V.setStorage(V.memoryAdapter());
    V.setClock(() => Date.now());
    await V.enable("pass-a1-longer");
    assert.equal(await V.enable("pass-b2-longer"), false);
  });

  test("بعد المسح الكامل التفعيل من جديد يعمل (لا حالة باقية)", async () => {
    V.setStorage(V.memoryAdapter());
    V.setClock(() => Date.now());
    await V.enable("pass-1-longer");
    await V.put("x", { v: 1 });
    await V.destroy();
    assert.equal(await V.isConfigured(), false);
    assert.equal(await V.enable("pass-2-longer"), true);
    assert.equal(await V.get("x"), null); // بند المسح لم يعد — سلوك المسح المقصود
  });
});

// ===== H3: سقف مجموعة تكرار WebXDC =====
const X = require("../../app/webxdc.js");

describe("H3: سقف مجموعة تكرار WebXDC (SERIALS_MAX)", () => {
  function freshHost() {
    X.clearConv("hc1");
    const env0 = X.launch("poll");
    assert.equal(X.ingest("hc1", env0, 1), "card"); // الجذري
    return env0;
  }
  function updEnv(inst, payload) { return { k: "app", a: "poll", i: inst, p: payload }; }

  test("التكرار بنفس المعرف يُرفض — التحديث لا يتضاعف", () => {
    freshHost();
    const inst = X.recordsFor("hc1").keys().next().value;
    assert.equal(X.ingest("hc1", updEnv(inst, { type: "vote", v: "u1", o: 0 }), 100), "update");
    const rec = X.recordsFor("hc1").get(inst);
    const before = rec.updates.length;
    assert.equal(X.ingest("hc1", updEnv(inst, { type: "vote", v: "u1", o: 0 }), 100), "update");
    assert.equal(rec.updates.length, before); // لا تضاعف
  });

  test("السقف يُفرَّغ بأمان — مجموعة التكرار محدودة والقيمة الجديدة تُقبل بعده", () => {
    freshHost();
    const inst = X.recordsFor("hc1").keys().next().value;
    const rec = X.recordsFor("hc1").get(inst);
    const MAX = X.SERIALS_MAX;
    assert.ok(MAX >= 1000);
    // ملء السقف فعلًا — العمليات رخيصة (أرقام في مجموعة)
    for (let s = 2; s <= MAX; s++) X.ingest("hc1", updEnv(inst, { type: "vote", v: "u1", o: 1 }), s);
    assert.ok(rec.serials.size <= MAX); // الحد محفوظ — لا نمو بلا قيد
    // بعد التفريغ: معرف قديم أُعيد إرساله يُقبل (الإعادة بلا ضرر — تطبيقات طيّة آخر-كتابة-يفوز)
    assert.equal(X.ingest("hc1", updEnv(inst, { type: "vote", v: "u1", o: 1 }), 50), "update");
    // ومعرف جديد حديث أيضًا يُقبل
    assert.equal(X.ingest("hc1", updEnv(inst, { type: "vote", v: "u2", o: 0 }), MAX + 7), "update");
    assert.ok(rec.serials.size <= MAX);
  });
});

// ===== H2: معرف المرفق (تكامل — خادم حقيقي معزول) =====
// ===== H4: حارس مصدر sw.js (تحقق حرفي — عامل الخدمة خارج متناول node --test) =====
describe("H4: حارس المسار النسبي في نقرة الإشعار (sw.js)", () => {
  const sw = fs.readFileSync(path.join(__dirname, "..", "..", "app", "sw.js"), "utf8");
  test("openWindow لا يستقبل url الخام — المرور عبر الحارس فقط", () => {
    assert.match(sw, /const safe = typeof url === "string" && url\.startsWith\("\/"\) && !url\.startsWith\("\/\/"\) \? url : "\/"/);
    assert.doesNotMatch(sw, /openWindow\(url\)/); // الاستدعاء الخام اختفى
    assert.match(sw, /openWindow\(safe\)/);
  });
});

const PORT = 3234;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-hardening-test-"));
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

async function api(p, { method = "POST", token = null, body = null, raw = null } = {}) {
  const headers = {};
  if (raw) headers["Content-Type"] = "application/octet-stream";
  else headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = "Bearer " + token;
  const payload = raw !== null ? raw : body ? JSON.stringify(body) : undefined;
  const r = await fetch(BASE + p, { method, headers, body: payload });
  const data = await r.json().catch(() => ({}));
  return { status: r.status, data };
}

function uniquePubKey() {
  const { generateKeyPairSync } = require("crypto");
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return publicKey.export({ type: "spki", format: "der" }).toString("base64");
}

let tA = "", convId = 0;

before(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "hardening-secret-123", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
  const ra = await api("/api/auth/register", {
    body: { username: "hd_alice", password: "secret123", publicKey: uniquePubKey(), locale: "ar" },
  });
  assert.equal(ra.status, 200);
  tA = ra.data.token;
  const cv = await api("/api/conversations", { token: tA, body: { type: "dm", members: [] } });
  assert.equal(cv.status, 200);
  convId = cv.data.id;
});

after(async () => {
  if (child) { try { child.kill("SIGTERM"); } catch { /* */ } await wait(300); }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});

describe("H2: معرف المرفق hex-32 حصرًا", () => {
  test("رفض مسارات الاجتياز والمعرفات المشوهة — قبل أي لمس للسجل أو القرص", async () => {
    for (const bad of [
      "..%2f..%2f..%2fetc%2fpasswd",
      "../../../etc/passwd",
      "%2e%2e%2fsecret.bin",
      "short",
      "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
      "g".repeat(32), // 32 حرفًا لكن ليس hex
    ]) {
      const r = await api("/api/attachments/" + bad, { method: "GET", token: tA });
      assert.equal(r.status, 404, "bad id accepted: " + bad);
    }
  });

  test("الرفع والجلب الصحيحان يعملان بعد التحصين (لا انكسار للمسار السليم)", async () => {
    const up = await api("/api/attachments?conversationId=" + convId, {
      token: tA, raw: Buffer.from("attachment-body-hardened"),
    });
    assert.equal(up.status, 200);
    const id = up.data.id;
    assert.match(id, /^[a-f0-9]{32}$/);
    const down = await fetch(BASE + "/api/attachments/" + id, {
      headers: { Authorization: "Bearer " + tA },
    });
    assert.equal(down.status, 200);
    assert.equal(Buffer.from(await down.arrayBuffer()).toString(), "attachment-body-hardened");
  });
});
