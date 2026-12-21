"use strict";
// مراجعة 2026-12-21 — اختبار انحدار مخرجات النشر والوصول (م1/م2/م3 + وصولية الإرسال):
// يثبّت الإصلاحات التي أثبتتها المراجعة المستقلة ضد 4966572 ويحميها من التراجع الصامت:
//   م1 القرص الدائم في render.yaml (كانت الخطة المجانية تفقد البيانات عند كل إعادة نشر)
//   م2 ربط منفذ التطبيق على حلقة المضيف + تمرير YIJEEB_FORCE_TLS في compose
//   م3 الخطوط داخل صورة Docker (كان /fonts/fonts.css يعيد 404 داخل الحاوية)
//   م4 أسماء وصول زرَي الإرسال في الواجهة (كان الرمز ➤ هو الاسم الوصولي الوحيد)
// كل التحقق هنا قراءة ملفات المستودع نفسها — لا شبكة ولا حاويات.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..", "..");
const read = (p) => fs.readFileSync(path.join(ROOT, p), "utf8");

test("م1 render.yaml: خطة starter بقرص دائم وDATA_DIR يشير إلى نقطة تثبيته", () => {
  const y = read("render.yaml");
  assert.doesNotMatch(y, /^\s*plan:\s*free\b/m, "خطة free تفقد البيانات عند كل إعادة نشر");
  assert.match(y, /^\s*plan:\s*starter\b/m);
  assert.match(y, /^\s+disk:\s*$/m, "كتلة القرص الدائم معرفة");
  assert.match(y, /^\s+mountPath:\s*\/var\/data\s*$/m);
  assert.match(y, /^\s+- key: DATA_DIR\s*$/m, "DATA_DIR معلن في envVars");
  assert.match(y, /^\s+value: \/var\/data\s*$/m, "DATA_DIR يشير إلى نقطة تثبيت القرص نفسها");
});

test("م2 docker-compose.yml: منفذ التطبيق على حلقة المضيف فقط + تمرير YIJEEB_FORCE_TLS", () => {
  const c = read("docker-compose.yml");
  assert.match(c, /"127\.0\.0\.1:3000:3000"/, "الربط على حلقة المضيف — الوكيل الموثق في docs/deploy.md §5 يصل إليه");
  assert.doesNotMatch(c, /^\s*-\s*"3000:3000"\s*$/m, "النشر على كل الواجهات يتيح تجاوز الوكيل مباشرة");
  assert.match(c, /YIJEEB_FORCE_TLS:\s*"\$\{YIJEEB_FORCE_TLS:-0\}"/,
    "ضبط .env لا يصل الحاوية بلا تمرير صريح — Compose يقرأ .env للتعويض فقط لا للحقن");
  assert.match(c, /TRUST_PROXY:\s*"\$\{TRUST_PROXY:-0\}"/);
  // TURN يظل منشورًا علنًا بقصد — ريليه الوسائط يعمل من الإنترنت
  assert.match(c, /"3478:3478\/udp"/);
});

test("م3 سلكية الخطوط كاملة: Dockerfile ينسخها وserver.js يقدمها وindex.html يطلبها", () => {
  const df = read("Dockerfile");
  assert.match(df, /COPY fonts \.\/fonts/, "بلا هذا السطر تعيد /fonts/fonts.css خطأ 404 داخل الصورة");
  assert.match(df, /COPY app \.\/app/);
  const server = read("server/server.js");
  assert.match(server, /app\.use\("\/fonts", express\.static\(path\.join\(__dirname, "\.\.", "fonts"\)/,
    "الخادم يقدم /fonts من مجلد fonts الجذري");
  const index = read("app/index.html");
  assert.match(index, /href="\/fonts\/fonts\.css"/, "الواجهة تطلب ورقة الخطوط");
  assert.ok(fs.existsSync(path.join(ROOT, "fonts", "fonts.css")), "fonts/fonts.css موجود في المستودع");
  const fontFiles = fs.readdirSync(path.join(ROOT, "fonts")).filter((f) => /\.(ttf|otf|woff2?)$/i.test(f));
  assert.ok(fontFiles.length > 0, "مجلد fonts يحوي ملفات خطوط فعلية: " + fontFiles.join(", "));
});

test("م4 زرا الإرسال (الدردشة والمساعد) باسم وصول معلن وموجود في القواميس الثلاثة", () => {
  const index = read("app/index.html");
  assert.match(index, /<button type="submit" class="send" data-i18n-aria="a11ySendMessage" aria-label="[^"]+">/,
    "زر إرسال الدردشة باسم وصول");
  assert.match(index, /<button type="submit" class="send" data-i18n-aria="a11yAsstSend" aria-label="[^"]+">/,
    "زر إرسال المساعد باسم وصول");
  assert.match(index, /id="rec-send" class="send" data-i18n="recSend"/,
    "زر إرسال التسجيل يأخذ اسمه الوصولي من نص data-i18n — يبقى كما هو");
  const dict = read("app/i18n.js");
  for (const key of ["a11ySendMessage", "a11yAsstSend"]) {
    const hits = dict.split(key).length - 1;
    assert.strictEqual(hits, 3, `${key} معرف في القواميس الثلاثة ar/en/fr (موجود ${hits} مرة)`);
  }
});

test("م5 نقطة الدخول تعيد تحميل سري التشفير المحفوظين في كل إقلاع — لا هوية قرص بلا مفتاحها", () => {
  // درس التحقق التشغيلي 2026-12-21: الإقلاع الأول يولّد السرين ويشفر القاعدة،
  // والإقلاع الثاني كان يحذّر فقط بلا إعادة تحميل — ففتح db.js قاعدة مشفرة
  // بلا مفتاح ورمى (fail-closed). النمط الصحيح مثل .jwt_secret: الملف المحفوظ
  // يُعاد قراءته ويُصدَّر للعملية قبل node server.js.
  const ep = read("scripts/docker-entrypoint.sh");
  for (const [env, file] of [["YIJEEB_DB_PASSWORD", ".db_password"], ["AGENTS_ANCHOR_KEY", ".agents_anchor_key"]]) {
    const reload = `${env}="$(tr -d ' \\n\\r' < "$DATA_DIR/${file}")"`;
    assert.ok(ep.includes(reload), `${env} يُعاد تحميله من ${file} عند وجوده`);
    assert.ok(ep.includes(`export ${env}`), `${env} يُصدَّر للعملية`);
  }
  assert.match(ep, /exec node server\.js/, "العملية تنطلق بعد تجهيز الأسرار");
});

