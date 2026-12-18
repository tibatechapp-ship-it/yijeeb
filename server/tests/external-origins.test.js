"use strict";
/* ============================================================
   P0-02 — حاجز الأصول الخارجية (الخطوط محلية بلا أطراف ثالثة):
   1) app/index.html بلا أي عنوان خارجي إطلاقًا (قبول صارم).
   2) كل صفحات app/*.html: وسوم تحميل الموارد (script/link/img/source/iframe)
      أصلها الأصل نفسه فقط — ولا أحد خارجي إطلاقًا (GSI يُحقن وقت التشغيل عند التفعيل فقط).
   3) fonts/fonts.css كل url() نسبية (لا googleapis/gstatic).
   4) server/security.js لا يذكر googleapis/gstatic في أي توجيه.
   5) HTTP حي: ترويسة CSP لا تذكر نطاقَي خطوط جوجل، و/fonts/fonts.css يُخدم 200.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const { before, after } = require("node:test");
const { spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const APP = path.join(__dirname, "..", "..", "app");
const FONTS = path.join(__dirname, "..", "..", "fonts");

function listHtml() {
  return fs.readdirSync(APP).filter((f) => f.endsWith(".html"));
}

test("app/index.html بلا أي عنوان خارجي إطلاقًا (قبول P0-02 الصارم)", () => {
  const s = fs.readFileSync(path.join(APP, "index.html"), "utf8");
  const hits = s.match(/https?:\/\//g);
  assert.equal(hits, null, `عناوين خارجية في index.html: ${hits && hits.length}`);
});

test("وسوم تحميل الموارد في كل app/*.html أصلها الأصل نفسه حصرًا", () => {
  const RESOURCE = /<(script|link|img|source|iframe)\b([^>]*)>/gi; // i: وسوم HTML غير حساسة لحالة الأحرف (CodeQL: bad filtering regexp)
  const ATTR_URL = /(?:\bsrc|\bhref)\s*=\s*"([^"]+)"/;
  const EXTERNAL_OK = []; // قائمة بيضاء فارغة عمدًا: لا مورد خارجي ساكن في أي صفحة
  for (const f of listHtml()) {
    const s = fs.readFileSync(path.join(APP, f), "utf8");
    let m;
    while ((m = RESOURCE.exec(s))) {
      const u = (m[2].match(ATTR_URL) || [])[1];
      if (!u) continue;
      if (/^(\/|#|data:|blob:|\.\/|manifest|mailto:)/.test(u) || !/^[a-z]+:\/\//i.test(u)) continue;
      const host = u.split("/")[2];
      assert.ok(EXTERNAL_OK.includes(host), `مورد خارجي غير مصرح في ${f}: ${u}`);
    }
  }
});

test("fonts/fonts.css بلا url() خارجية", () => {
  const s = fs.readFileSync(path.join(FONTS, "fonts.css"), "utf8");
  const urls = [...s.matchAll(/url\(\s*(['"]?)([^'")]+)\1\s*\)/g)].map((m) => m[2]);
  assert.ok(urls.length > 0, "fonts.css بلا خطوط أصلًا؟");
  for (const u of urls) assert.ok(!/^(https?:)?\/\//.test(u), `url خارجية في fonts.css: ${u}`);
});

test("server/security.js لا يسمح لنطاقَي خطوط جوجل في الكود (بعد تجريد التعليقات)", () => {
  let s = fs.readFileSync(path.join(__dirname, "..", "security.js"), "utf8");
  s = s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, ""); // التعليقات التوثيقية ليست توجيهًا
  assert.ok(!s.includes("googleapis"), "googleapis موجودة في كود security.js");
  assert.ok(!s.includes("gstatic"), "gstatic موجودة في كود security.js");
});

/* ── HTTP حي ── */
const PORT = 3272;
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-origins-test-"));
let child = null;
let logs = "";
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitHealth() {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + "/health"); if (r.ok) return; } catch { /* */ }
    await wait(100);
  }
  throw new Error("server did not start\n" + logs);
}

before(async () => {
  child = spawn(process.execPath, [path.join(__dirname, "..", "server.js")], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, PORT: String(PORT), DATA_DIR: TMP, JWT_SECRET: "origins-test-secret", AGENTS_ENABLED: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => { logs += d; });
  child.stderr.on("data", (d) => { logs += d; });
  await waitHealth();
});
after(async () => { if (child) child.kill("SIGKILL"); });

test("ترويسة CSP الحية بلا نطاقَي خطوط جوجل وfonts.css يُخدم 200", async () => {
  const r = await fetch(BASE + "/");
  assert.ok(r.ok);
  const csp = r.headers.get("content-security-policy") || "";
  assert.ok(csp.length > 0, "لا ترويسة CSP؟");
  assert.ok(!csp.includes("googleapis"), "CSP يسمح googleapis");
  assert.ok(!csp.includes("gstatic"), "CSP يسمح gstatic");
  const f = await fetch(BASE + "/fonts/fonts.css");
  assert.equal(f.status, 200);
});
