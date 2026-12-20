"use strict";
/* ============================================================
   اختبار E2E حقيقي (Playwright + Chromium) — P0-3
   يبدأ خادمًا معزولًا ثم يختبر: التسجيل، رمز الاستعادة، الجلسات،
   2FA/TOTP، رقم الأمان/QR، ووكلاء الخادم.
   التشغيل: node smoke.e2e.js
   ============================================================ */
const { chromium } = require("playwright");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");

const PORT = 3218;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-e2e-"));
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

function totp(secret) {
  const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const s = String(secret).replace(/=+$/, "").toUpperCase();
  let bits = 0, val = 0; const out = [];
  for (const c of s) {
    const i = B32.indexOf(c); if (i < 0) throw new Error("bad base32");
    val = (val << 5) | i; bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  const key = Buffer.from(out);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const h = crypto.createHmac("sha1", key).update(buf).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

(async () => {
  child = spawn(process.execPath, [SERVER], {
    cwd: path.join(__dirname, "..", "server"),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "e2e-secret-123" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();

  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  try {
    const uname = "e2e" + Date.now().toString(36);
    await page.goto(BASE + "/", { waitUntil: "domcontentloaded", timeout: 45000 });
    await page.click('[data-mode="register"]');
    await page.fill("#username", uname);
    await page.fill("#password", "secret123");
    await page.click("#auth-submit");
    await page.waitForSelector("#recovery-modal:not(.hidden)");
    const RECOVERY_CODE = (await page.textContent("#recovery-display")).trim();
    if (!RECOVERY_CODE || RECOVERY_CODE.length < 10) throw new Error("recovery code not shown");
    await page.check("#ack-recovery");
    await page.click("#confirm-recovery");
    await page.waitForSelector("#chat:not(.hidden)");

    const tokenA = await page.evaluate(() => sessionStorage.getItem("yijeeb_token"));
    if (!tokenA) throw new Error("no token after register");

    // مستخدم ثانٍ بمفتاح P-256 حقيقي + محادثة خاصة
    const ecdh = crypto.createECDH("prime256v1");
    ecdh.generateKeys();
    const peerPk = ecdh.getPublicKey(null, "uncompressed").toString("base64");
    await fetch(BASE + "/api/auth/register", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: uname + "_peer", password: "secret123", publicKey: peerPk }),
    });
    const CONVJ = await (await fetch(BASE + "/api/conversations", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + tokenA },
      body: JSON.stringify({ type: "dm", members: [uname + "_peer"] }),
    })).json();

    // الجلسات + لوحة الأمان + الأجهزة المرتبطة (WS-3.2)
    await page.click("#settings-btn");
    await page.click("#security-details summary");
    await page.waitForFunction(() => document.querySelector("#sessions-box")?.textContent.includes("هذا الجهاز"));
    await page.waitForFunction(() => document.querySelector("#devices-box")?.textContent.includes("الجهاز الحالي"));
    await page.waitForSelector("#twofa-box button");

    // رقم الأمان/QR للمحادثة الخاصة
    await page.click("#close-settings");
    await page.reload();
    await page.waitForSelector("#list .conv");
    await page.click(`#list .conv:has-text("${uname}_peer")`);
    await page.waitForSelector("#safety-btn:not(.hidden)");
    await page.click("#safety-btn");
    await page.waitForSelector("#safety-modal:not(.hidden)");
    const safetyText = await page.textContent("#safety-number");
    if (!safetyText || safetyText.trim() === "—") throw new Error("safety number not rendered");
    const qrSrc = await page.getAttribute("#safety-qr", "src");
    if (!qrSrc || !qrSrc.startsWith("data:image/png")) throw new Error("QR image not generated");
    await page.click("#safety-close");

    // وكلاء الخادم
    await page.click("#assistant-btn");
    await page.click("#asst-tab-server");
    await page.fill("#asst-input", "مهامي");
    await page.click('#asst-form button[type="submit"]');
    await page.waitForFunction(() => document.querySelector("#asst-msgs")?.textContent.includes("تم تنفيذ"));

    // ===== WS-3.2b: نقل المفاتيح بين الأجهزة (متصفحان حقيقيان) =====
    // جهاز ثانٍ بلا هوية محلية: أول دخول = مسار احتياطي برمز الاستعادة (لا تغليفة بعد)
    let dialogsB = 0;
    const pageB = await browser.newPage();
    pageB.on("dialog", (d) => { dialogsB++; d.accept(RECOVERY_CODE); });
    await pageB.goto(BASE + "/", { waitUntil: "domcontentloaded", timeout: 45000 });
    await pageB.fill("#username", uname);
    await pageB.fill("#password", "secret123");
    await pageB.click("#auth-submit");
    await pageB.waitForSelector("#chat:not(.hidden)");
    if (dialogsB !== 1) throw new Error("device B first login: expected 1 recovery prompt, got " + dialogsB);

    // الجهاز الأول يعيد الإقلاع فيزامن التغليفات — ننتظر ظهور تغليفة جهاز B عبر جلسة API
    await page.reload();
    await page.waitForSelector("#list .conv");
    const devB = await pageB.evaluate(() => localStorage.getItem("yijeeb_device"));
    if (!devB) throw new Error("device B id missing");
    let wrapReady = false;
    for (let i = 0; i < 40; i++) {
      const lr = await fetch(BASE + "/api/auth/login", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: uname, password: "secret123", device: { id: devB, name: "Poll", platform: "E2E" } }),
      });
      const lj = await lr.json();
      if (lj.token) {
        const wr = await fetch(BASE + "/api/auth/devices/key-wrap", { headers: { Authorization: "Bearer " + lj.token } });
        if (wr.ok) { wrapReady = true; break; }
      }
      await wait(300);
    }
    if (!wrapReady) throw new Error("key wrap for device B never appeared");

    // الجهاز الثاني يفقد هوية الحساب المحلية ثم يدخل من جديد — هذه المرة بالنقل المشفّر
    // (مفتاح الجهاز نفسه يبقى، فالتغليفة الموجهة لمفتاحه العام تُفك عنده فعلاً)
    await pageB.evaluate(() => sessionStorage.removeItem("yijeeb_token"));
    // W3 (FE-002): رمز التحديث الآن في كوكي HttpOnly — إزالة الرمز وحدها كانت
    // تُحيي الجلسة صامتًا عبر الكوكي عند الإقلاع فلا تظهر شاشة الدخول أصلًا.
    // الاختبار هنا يعقد عقد «هوية محلية مفقودة ⇒ دخول جديد»، فالكوكي يُمسح معه.
    await pageB.context().clearCookies();
    await pageB.evaluate(() => new Promise((res, rej) => {
      const req = indexedDB.open("yijeeb", 1);
      req.onupgradeneeded = () => req.result.createObjectStore("kv");
      req.onsuccess = () => {
        const tx = req.result.transaction("kv", "readwrite");
        tx.objectStore("kv").delete("myKeypair");
        tx.oncomplete = res; tx.onerror = () => rej(tx.error);
      };
      req.onerror = () => rej(req.error);
    }));
    await pageB.goto(BASE + "/", { waitUntil: "domcontentloaded", timeout: 45000 });
    await pageB.fill("#username", uname);
    await pageB.fill("#password", "secret123");
    await pageB.click("#auth-submit");
    await pageB.waitForSelector("#chat:not(.hidden)");
    if (dialogsB !== 1) throw new Error("device key transfer must not prompt dialogs, got " + dialogsB);

    // لوحة الأجهزة على الجهاز الثاني: تأكيد استلام المفاتيح + أجهزة مرتبطة
    await pageB.click("#settings-btn");
    await pageB.click("#security-details summary");
    await pageB.waitForFunction(() => document.querySelector("#devices-box")?.textContent.includes("تم استلام مفاتيح الحساب"));
    await pageB.waitForFunction(() => document.querySelector("#devices-box")?.textContent.includes("الجهاز الحالي"));
    await pageB.close();

    // ===== WS-3.4: Double Ratchet — DM بين متصفحين حقيقيين =====
    const rts = "rt" + Date.now().toString(36);
    const page2 = await browser.newPage();
    for (const p of [page, page2]) {
      p.on("console", (msg) => { logs += `[console:${msg.type()}] ${msg.text()}\n`; });
      p.on("pageerror", (err) => { logs += `[pageerror] ${err.message}\n`; });
      p.on("socket-message-reject", () => { logs += "[reject]\n"; });
    }
    await page2.goto(BASE + "/", { waitUntil: "domcontentloaded", timeout: 45000 });
    await page2.click('[data-mode="register"]');
    await page2.fill("#username", rts);
    await page2.fill("#password", "secret123");
    await page2.click("#auth-submit");
    await page2.waitForSelector("#chat:not(.hidden)");
    await page2.check("#ack-recovery");
    await page2.click("#confirm-recovery");
    await page2.waitForSelector("#chat:not(.hidden)");
    const tokenB = await page2.evaluate(() => sessionStorage.getItem("yijeeb_token"));
    if (!tokenB) throw new Error("no token B for ratchet test");

    // محادثة DM من A إلى B — الطرفان بمفاتيح WebCrypto حقيقية
    const dm = await fetch(BASE + "/api/conversations", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + tokenA },
      body: JSON.stringify({ type: "dm", members: [rts] }),
    });
    const dmId = (await dm.json()).id;
    if (!dmId) throw new Error("ratchet DM not created");

    // A يفتح المحادثة (تظهر باسم الطرف rts) — B يفتحها (تظهر باسم الطرف uname)
    await page.reload();
    await page.waitForSelector("#list .conv");
    await page.click(`#list .conv:has-text("${rts}")`);
    await page.waitForSelector("#chat-area:not(.hidden)");
    await page.waitForFunction(() => window.__ready && window.__ready.conv && window.__ready.key && window.__ready.socket);
    await page2.reload();
    await page2.waitForSelector("#list .conv");
    await page2.click("#list .conv");
    await page2.waitForSelector("#chat-area:not(.hidden)");
    await page2.waitForFunction(() => window.__ready && window.__ready.conv && window.__ready.key && window.__ready.socket);
    // A يرسل عبر الرتشة → B يفك ويعرض الصريح
    const secretA = "رسالة سرية عبر الرتشة " + Date.now();
    await page.fill("#msg-input", secretA);
    await page.click('#send-form button[type="submit"]');
    // انتظار ظهور الرسالة في سجل الخادم (يرسل المرسل أيضًا رسالته عبر البث)
    await page.waitForFunction((s) => document.querySelector("#messages")?.textContent.includes(s), secretA);
    await page2.waitForFunction((s) => document.querySelector("#messages")?.textContent.includes(s), secretA);
    // B يرد → A يفك ويعرض الصريح (خطوة الرتشة المعاكسة)
    const secretB = "رد مشفر بارتشة " + Date.now();
    await page2.fill("#msg-input", secretB);
    await page2.click('#send-form button[type="submit"]');
    try {
      const h0 = await fetch(BASE + `/api/conversations/${dmId}/messages`, { headers: { Authorization: "Bearer " + tokenA } });
      const j0 = await h0.json();
      logs += `[diag] history count=${j0.messages.length} types=${j0.messages.map((m) => m.type).join(",")}\n`;
      const bMsg = j0.messages.find((m) => m.senderId !== undefined && m.senderName === rts);
      if (bMsg) {
        const dec = Buffer.from(bMsg.ciphertext, "base64").toString("utf8");
        logs += `[diag] B wire: ${dec.slice(0, 120)}\n`;
      } else {
        logs += "[diag] B reply NOT in history\n";
      }
    } catch (de) { logs += "[diag] history fetch failed: " + de.message + "\n"; }
    await page.waitForFunction((s) => document.querySelector("#messages")?.textContent.includes(s), secretB);

    // التحقق السلكي: رسالة DM على الخادم بصيغة v:2 (الترويسة داخل الحمولة المعتمة)
    const hist = await fetch(BASE + `/api/conversations/${dmId}/messages`, {
      headers: { Authorization: "Bearer " + tokenA },
    });
    const histJson = await hist.json();
    const wireMsgs = histJson.messages.filter((m) => m.type === "text");
    if (!wireMsgs.length) throw new Error("no wire messages");
    const decoded = Buffer.from(wireMsgs[0].ciphertext, "base64").toString("utf8");
    const outer = JSON.parse(decoded);
    if (outer.v !== 2 || !outer.w || !outer.w.rh || !outer.w.rh.dh) throw new Error("wire is not ratchet v:2: " + decoded.slice(0, 60));
    // حالة الرتشة مخزنة محليًا لدى الطرفين ولم تغادر المتصفح
    for (const p of [page, page2]) {
      const hasState = await p.evaluate(() => Object.keys(localStorage).some((k) => k.startsWith("yijeeb-dr:")));
      if (!hasState) throw new Error("ratchet state missing locally");
    }
    // استمرارية: إعادة تحميل الطرفين وفتح المحادثة — التاريخ (رسالتي + رسالة الطرف) يُفك من الحالة المحلية
    await page.reload();
    await page.waitForSelector("#list .conv");
    await page.click(`#list .conv:has-text("${rts}")`);
    await page.waitForFunction((s) => document.querySelector("#messages")?.textContent.includes(s), secretA);
    await page.waitForFunction((s) => document.querySelector("#messages")?.textContent.includes(s), secretB);
    await page2.reload();
    await page2.waitForSelector("#list .conv");
    await page2.click("#list .conv");
    await page2.waitForFunction((s) => document.querySelector("#messages")?.textContent.includes(s), secretA);
    await page2.waitForFunction((s) => document.querySelector("#messages")?.textContent.includes(s), secretB);

    // ===== F7-ت22: WebXDC — استفتاء مشفر عبر مسار الرسائل (متصفحان حقيقيان) =====
    // A يطلق استفتاء من القائمة المسموحة → بطاقة مع iframe sandbox عند الطرفين،
    // A ينشئ السؤال من داخل الإطار → يعبر الرتشة إلى B، B يصوت → العد يتحدث لدى A
    const waitFrame = async (p, urlPart, timeout = 15000) => {
      const t0 = Date.now();
      while (Date.now() - t0 < timeout) {
        const f = p.frames().find((f) => f.url().includes(urlPart));
        if (f) return f;
        await wait(150);
      }
      throw new Error("frame not found: " + urlPart);
    };
    await page.click("#app-btn");
    await page.click('.msg-menu button:has-text("استفتاء")');
    // بطاقة التطبيق عند A وB (التحديثات تصل عبر صدى البث) — والإطار بانتظار تنقله
    await page.waitForSelector(".app-card .app-frame");
    const frameA = await waitFrame(page, "/webxdc/poll/");
    await frameA.waitForSelector("#setup", { state: "visible", timeout: 15000 });
    // A ينشئ الاستفتاء من داخل الإطار (postMessage → مضيف → مسار الرسائل المشفر)
    await frameA.fill("#q", "أفضل وقت للاجتماع؟");
    await frameA.fill(".o >> nth=0", "صباحًا");
    await frameA.fill(".o >> nth=1", "مساءً");
    await frameA.click("#publish");
    // B: بطاقة + إطار + السؤال يظهر بعد عبور الرتشة
    await page2.waitForSelector(".app-card .app-frame");
    const frameB = await waitFrame(page2, "/webxdc/poll/");
    await frameB.waitForSelector("#poll-q:not(:empty)", { timeout: 20000 });
    const qAtB = await frameB.textContent("#poll-q");
    if (!qAtB || !qAtB.includes("أفضل وقت")) throw new Error("poll config did not cross the message path to B");
    // B يصوت "مساءً" (الخيار الثاني)
    await frameB.click('.opt:has-text("مساءً") button');
    // A يرى التصويت — العد يتحدث عند المرسل (تطابق الحالة عبر المسار المشفر)
    await frameA.waitForFunction(() => {
      const cnt = document.querySelectorAll("#poll-opts .cnt");
      return cnt.length === 2 && cnt[1].textContent === "1";
    }, { timeout: 20000 });
    // استمرارية: إعادة تحميل A — التاريخ يعاد ويُبنى الاستفتاء من التحديثات المخزنة
    await page.reload();
    await page.waitForSelector("#list .conv");
    await page.click(`#list .conv:has-text("${rts}")`);
    await page.waitForSelector(".app-card .app-frame");
    const frameA2 = await waitFrame(page, "/webxdc/poll/");
    await frameA2.waitForFunction(() => {
      const cnt = document.querySelectorAll("#poll-opts .cnt");
      return cnt.length === 2 && cnt[1].textContent === "1";
    }, { timeout: 20000 });

    // ===== F5-ت9-ج: الباكفيل التزايدي عند الانقطاع (نمط TangSengDaoDao المشفّر) =====
    // A يفقد الاتصال داخل الصفحة — B يرسل رسالتين — A يعود: الرسالتان تظهران مرة
    // واحدة بالضبط دون مسح DOM (عقدة قديمة معلّمة تبقى حية)، ثم رسالة ثالثة تصل
    // حيًّا (إعادة الانضمام للغرفة عند connect — بغيرها تضيع الرسائل الحية بعد القطع)
    await page.evaluate(() => { const el = document.querySelector("#messages .msg"); if (el) el.dataset.keep = "1"; });
    await page.evaluate(() => state.socket.disconnect());
    await page.waitForFunction(() => window.__ready.socket === false, { timeout: 10000 });
    const off1 = "فاتت أثناء القطع ١ " + Date.now();
    const off2 = "فاتت أثناء القطع ٢ " + Date.now();
    await page2.fill("#msg-input", off1);
    await page2.click('#send-form button[type="submit"]');
    await wait(400);
    await page2.fill("#msg-input", off2);
    await page2.click('#send-form button[type="submit"]');
    // العودة: socket.io يعيد الاتصال → connect → إعادة الانضمام + الباكفيل التزايدي
    await page.evaluate(() => state.socket.connect());
    await page.waitForFunction((s) => document.querySelector("#messages")?.textContent.includes(s), off1, { timeout: 25000 });
    await page.waitForFunction((s) => document.querySelector("#messages")?.textContent.includes(s), off2);
    // بلا مسح DOM: العقدة المعلّمة ما تزال نفسها، والرسالتان بمرة واحدة لكل منهما
    const keepAlive = await page.evaluate(() => document.querySelector("#messages .msg[data-keep='1']") != null);
    if (!keepAlive) throw new Error("backfill wiped the DOM (full rebuild) instead of incremental append");
    for (const s of [off1, off2]) {
      const cnt = await page.evaluate((txt) => [...document.querySelectorAll("#messages .msg")].filter((el) => el.textContent.includes(txt)).length, s);
      if (cnt !== 1) throw new Error("backfilled message rendered " + cnt + " times");
    }
    // hybrid: رسالة حية تصل بعد العودة — إعادة الانضمام عند connect فعلت
    const live3 = "حية بعد العودة " + Date.now();
    await page2.fill("#msg-input", live3);
    await page2.click('#send-form button[type="submit"]');
    await page.waitForFunction((s) => document.querySelector("#messages")?.textContent.includes(s), live3, { timeout: 15000 });

    await page2.close();

    // عودة A لقائمة المحادثات حتى يتابع قسم 2FA من الواجهة الرئيسية
    await page.click("#back");
    await page.waitForSelector("#list:not(.hidden)");

    // 2FA: تفعيل + رمز TOTP + رموز استرداد
    await page.click("#settings-btn");
    await page.click("#security-details summary");
    await page.waitForSelector("#twofa-box button");
    await page.click("#twofa-box button");
    // مراجعة 2026-12 (v4-ع2): التفعيل الآن خلف تأكيد كلمة المرور — رمز وصول مسروق
    // (نافذة 15د) لم يعد قادرًا على إقفال الحساب خلف TOTP يملكه المهاجم
    await page.waitForSelector("#twofa-box input[type=password]");
    await page.fill("#twofa-box input[type=password]", "secret123");
    await page.click("#twofa-box button:has-text('تفعيل 2FA')");
    await page.waitForSelector("#twofa-box .recovery-codes");
    const secret = (await page.textContent("#twofa-box .recovery-codes")).trim();
    await page.fill("#twofa-box input", totp(secret));
    await page.click("#twofa-box button:has-text('تفعيل الرمز')");
    await page.waitForFunction(() => document.querySelectorAll("#twofa-box .recovery-line").length === 8);

    console.log("E2E PASS — register, sessions, safety/QR, agents, device key transfer, 2FA, double ratchet, webxdc poll, offline backfill");
    await browser.close();
  } catch (e) {
    console.error("E2E FAIL:", e.message);
    console.error((e.stack || "").split("\n").slice(0, 4).join("\n"));
    try {
      const dump = async (name, p) => {
        try {
          const info = await p.evaluate(() => ({
            n: document.querySelectorAll("#messages .msg").length,
            mids: [...document.querySelectorAll("#messages .msg")].map((el) => el.dataset.mid || "-").slice(-12),
            tail: (document.querySelector("#messages")?.textContent || "").slice(-500),
          }));
          console.error(`[dump ${name}] msgs=${info.n} mids=[${info.mids.join(",")}] tail=${info.tail.replace(/\s+/g, " ").slice(-300)}`);
        } catch (de) { console.error(`[dump ${name}] unavailable:`, de.message); }
      };
      await dump("A", page); if (page2) await dump("B", page2);
      // تشخيص إضافي: آخر رسائل الخادم للمحادثة النشطة — هل وصلت الرسالة المفقودة للخادم أصلًا؟
      try {
        const srv = await page.evaluate(async () => {
          const c = state.activeConv;
          if (!c) return null;
          const r = await fetch(`/api/conversations/${c.id}/messages`, { headers: { Authorization: "Bearer " + sessionStorage.getItem("yijeeb_token") } });
          const d = await r.json();
          return (d.messages || []).slice(-8).map((m) => m.id + ":" + (m.ciphertext || "").length + "b");
        });
        console.error(`[server-tail]`, srv && srv.join(" | "));
      } catch (de) { console.error("[server-tail] unavailable:", de.message); }
    } catch { /* */ }
    console.error("LOGS:", logs.slice(-3000));
    try { await browser.close(); } catch { /* */ }
    process.exitCode = 1;
  } finally {
    if (child) {
      try { child.kill("SIGTERM"); } catch { /* */ }
      // مراجعة 2026-12 (v4-ط15): تصعيد بعد مهلة — إغلاق رشيق قد يعلق انتظارًا للمقابس
      // فيبقى الخادم ممسكًا المنفذ فيسمّم كل جولات e2e التالية بصمت (خادم يتيم واحد
      // أفسد قراءات عدة جولات في جولة 2026-12 قبل اكتشافه). SIGKILL بعد ثانية ونصف.
      setTimeout(() => { try { child.kill("SIGKILL"); } catch { /* */ } }, 1500);
    }
    await wait(300);
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
  }
})();
