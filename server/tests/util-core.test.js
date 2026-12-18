"use strict";
/* ============================================================
   اختبار ADR-010 م2 (وحدوي): الحزمة النقية المستخرجة util-core —
   أول وحدة عميل تُختبر معزولة في node بنفس الشيفرة التي تشغّلها
   المتصفح (نمط UMD: module.exports هنا وwindow.YijUtil هناك).
   العقد: سلوك الدوال الست النقية محدد ومثبت — أي تغيير مستقبلي
   عليها يمر عبر هذا الملف قبل المراجعة.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const YijUtil = require("../../app/util-core.js");

// ---------- jwtMsLeft: صلاحية التوكن من حقل exp ----------
function makeJwt(payloadObj) {
  const b64url = (buf) => Buffer.from(buf).toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  return `${b64url('{"alg":"HS256"}')}.${payloadObj ? b64url(JSON.stringify(payloadObj)) : "garbage!"}.${b64url("sig")}`;
}

test("jwtMsLeft: توكن صالح ينتهي بعد دقيقة — القيمة داخل النطاق المتوقع", () => {
  const tok = makeJwt({ exp: Math.floor(Date.now() / 1000) + 60 });
  const ms = YijUtil.jwtMsLeft(tok);
  assert.ok(ms > 55_000 && ms <= 60_000, `ms=${ms}`);
});

test("jwtMsLeft: توكن منتهٍ يعطي قيمة سالبة — إشارة انتهاء دقيقة لا صفر غامض", () => {
  const tok = makeJwt({ exp: Math.floor(Date.now() / 1000) - 120 });
  assert.ok(YijUtil.jwtMsLeft(tok) < 0);
});

test("jwtMsLeft: مدخلات فاسدة كلها تعيد 0 بلا استثناء (توكن ناقص/غائب/حمولة غير JSON/بلا exp)", () => {
  assert.strictEqual(YijUtil.jwtMsLeft("not-a-jwt"), 0);
  assert.strictEqual(YijUtil.jwtMsLeft("a.b"), 0);
  assert.strictEqual(YijUtil.jwtMsLeft(""), 0);
  assert.strictEqual(YijUtil.jwtMsLeft(undefined), 0);
  assert.strictEqual(YijUtil.jwtMsLeft("h.garbage!.s"), 0);
  const noExp = makeJwt({ sub: "u1" });
  assert.strictEqual(YijUtil.jwtMsLeft(noExp), 0);
});

// ---------- avColor: تجزئة ثابتة النتيجة على لوحة الألوان ----------
test("avColor: نفس الاسم يعطي نفس اللون دومًا (ثبات النتيجة)", () => {
  assert.strictEqual(YijUtil.avColor("أحمد"), YijUtil.avColor("أحمد"));
  assert.strictEqual(YijUtil.avColor("user-99"), YijUtil.avColor("user-99"));
});

test("avColor: الناتج داخل لوحة الألوان حصرًا، والتوزيع فعلي لا لون واحد", () => {
  const palette = new Set(YijUtil.AV_COLORS);
  const names = Array.from({ length: 24 }, (_, i) => `اسم-${i}-مختلف`);
  const seen = new Set(names.map(YijUtil.avColor));
  for (const c of seen) assert.ok(palette.has(c), `${c} خارج اللوحة`);
  assert.ok(seen.size >= 4, `توزيع ضعيف: ${seen.size} ألوان فقط`);
});

// ---------- fmtSize / fmtDur: تنسيق البايتات والمدد ----------
test("fmtSize: الحدود الثلاثة B/KB/MB بدقة عرض واحد", () => {
  assert.strictEqual(YijUtil.fmtSize(512), "512 B");
  assert.strictEqual(YijUtil.fmtSize(0), "0 B");
  assert.strictEqual(YijUtil.fmtSize(1024), "1.0 KB");
  assert.strictEqual(YijUtil.fmtSize(1536), "1.5 KB");
  assert.strictEqual(YijUtil.fmtSize(3 * 1024 * 1024), "3.0 MB");
});

test("fmtDur: دقائق:ثوانٍ مع حشو الصفر، ومدد فوق الساعة تتراكم دقائق", () => {
  assert.strictEqual(YijUtil.fmtDur(0), "0:00");
  assert.strictEqual(YijUtil.fmtDur(9), "0:09");
  assert.strictEqual(YijUtil.fmtDur(65), "1:05");
  assert.strictEqual(YijUtil.fmtDur(600), "10:00");
  assert.strictEqual(YijUtil.fmtDur(3725), "62:05");
});

// ---------- formatSafety: رقم الأمان البشري ----------
test("formatSafety: 40 خانة → 8 مجموعات من 5 بأحرف كبيرة مفصولة بمسافة", () => {
  const hex = "abcdef0123".repeat(4); // 40 خانة
  const out = YijUtil.formatSafety(hex);
  const groups = out.split(" ");
  assert.strictEqual(groups.length, 8);
  for (const g of groups) assert.match(g, /^[0-9A-F]{5}$/);
  assert.strictEqual(out, "ABCDE F0123 ABCDE F0123 ABCDE F0123 ABCDE F0123");
});

test("formatSafety: قيمة غائبة تعطي شرطة، وقيمة أطول من 40 تُقص", () => {
  assert.strictEqual(YijUtil.formatSafety(""), "—");
  assert.strictEqual(YijUtil.formatSafety(null), "—");
  const long = "f".repeat(80);
  const expected = Array.from({ length: 8 }, () => "FFFFF").join(" "); // 40 خانة = 8 مجموعات، فائض الـ80 يُقص
  assert.strictEqual(YijUtil.formatSafety(long), expected);
});

// ---------- urlB64ToUint8Array: فك base64url بلا حشو ----------
test("urlB64ToUint8Array: فك صحيح مع حروف url-safe وتصحيح الحشو الناقص", () => {
  assert.deepStrictEqual([...YijUtil.urlB64ToUint8Array("aGVsbG8")], [104, 101, 108, 108, 111]);
  assert.deepStrictEqual([...YijUtil.urlB64ToUint8Array("aGVsbG8=")], [104, 101, 108, 108, 111]);
});

test("urlB64ToUint8Array: دورة كاملة 32 بايت — فك ما شُفّر بbase64url يعيد البايتات نفسها", () => {
  const raw = Buffer.from("Yijeeb-test-vector-32-bytes-ok!!", "utf8"); // 32 بايت
  const b64url = raw.toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  const out = YijUtil.urlB64ToUint8Array(b64url);
  assert.strictEqual(out.length, 32);
  assert.deepStrictEqual(Buffer.from(out).toString("utf8"), "Yijeeb-test-vector-32-bytes-ok!!");
});
