"use strict";
/* ============================================================
   عقد نافذة TOTP بعدّادات ثابتة — KWAEN-4 الموجة الثانية (TEST-001)
   الاختبار HTTP لنافذة ±1 عائم زمنيًا: توليد الرمز يحسب العداد من
   ساعة الحائط لحظة التوليد، والتحقق لحظة الوصول — تجاوز حد الـ30ث
   بينهما يُخرج رمز −1 من النافذة (فشل CI موثق: run 50623999571 على
   Node 26). النواة النقية verifyTotpAt (استُخرجت في هذه الموجة)
   تثبت دلالات النافذة بعدّادات مثبتة بلا أي ساعة حائط — فشل هنا
   معناه عيب منطق لا توقيت.
   يطلب auth.js بعد عزل DATA_DIR في مجلد مؤقت خاص به.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "yijeeb-totp-window-"));
process.env.DATA_DIR = TMP;
const { verifyTotp, verifyTotpAt, generateTotpCode } = require("../auth");

/* نفس ترميز الخادم حرفيًا: السر base32، العداد writeBigUInt64BE */
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32Encode(buf) {
  let bits = 0, val = 0, out = "";
  for (const b of buf) {
    val = (val << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}
function base32Decode(str) {
  const s = String(str || "").replace(/=+$/, "").toUpperCase().replace(/\s/g, "");
  let bits = 0, val = 0; const out = [];
  for (const c of s) {
    const idx = B32.indexOf(c);
    if (idx < 0) throw new Error("bad base32");
    val = (val << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function hotpAt(secret, counter) {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac("sha1", base32Decode(secret)).update(buf).digest();
  const off = h[h.length - 1] & 0x0f;
  return String((h.readUInt32BE(off) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

const SECRET = base32Encode(Buffer.from("kwaen4-window-contract-secret"));
const C = 59_000_000; // عدّاد ثابت بعيد عن أي حد زمني

test("اتساق الخوارزمية: hotpAt يطابق نواقل RFC 4226 (D1) على نفس الترميز", () => {
  const RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  assert.equal(hotpAt(RFC_SECRET, 0), "755224");
  assert.equal(hotpAt(RFC_SECRET, 9), "520489");
});

test("النافذة ±1: رمز العدّاد الحالي يُقبل", () => {
  assert.equal(verifyTotpAt(SECRET, hotpAt(SECRET, C), C), true);
});

test("النافذة ±1: رمز العدّاد السابق (−1) يُقبل — الاتجاه الذي كان عائمًا في HTTP", () => {
  assert.equal(verifyTotpAt(SECRET, hotpAt(SECRET, C - 1), C), true);
});

test("النافذة ±1: رمز العدّاد التالي (+1) يُقبل", () => {
  assert.equal(verifyTotpAt(SECRET, hotpAt(SECRET, C + 1), C), true);
});

test("خارج النافذة: −2 و+2 يُرفضان صراحةً", () => {
  assert.equal(verifyTotpAt(SECRET, hotpAt(SECRET, C - 2), C), false, "−2 خارج النافذة");
  assert.equal(verifyTotpAt(SECRET, hotpAt(SECRET, C + 2), C), false, "+2 خارج النافذة");
});

test("مدخل غير رقمي/قصير/طويل يُرفض بلا استهلاك نافذة", () => {
  assert.equal(verifyTotpAt(SECRET, "", C), false);
  assert.equal(verifyTotpAt(SECRET, "123", C), false);
  assert.equal(verifyTotpAt(SECRET, "1234567", C), false);
  assert.equal(verifyTotpAt(SECRET, "abcdef", C), false);
  assert.equal(verifyTotpAt(SECRET, null, C), false);
  assert.equal(verifyTotpAt(SECRET, undefined, C), false);
});

test("النافذة الضيقة: window=0 تقبل الحالي حصرًا", () => {
  assert.equal(verifyTotpAt(SECRET, hotpAt(SECRET, C), C, 0), true);
  assert.equal(verifyTotpAt(SECRET, hotpAt(SECRET, C - 1), C, 0), false);
  assert.equal(verifyTotpAt(SECRET, hotpAt(SECRET, C + 1), C, 0), false);
});

test("اتساق verifyTotp الزمني مع النواة: رمز العداد الحالي للساعة يُقبل", (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  t.mock.timers.setTime(C * 30000);
  assert.equal(verifyTotp(SECRET, hotpAt(SECRET, C)), true);
  assert.equal(verifyTotp(SECRET, hotpAt(SECRET, C + 1)), true);
  assert.equal(verifyTotp(SECRET, hotpAt(SECRET, C - 1)), true);
  assert.equal(verifyTotp(SECRET, hotpAt(SECRET, C + 2)), false);
  t.mock.timers.reset();
});

test("اتساق generateTotpCode مع hotpAt عند offset 0 و1 (محاكاة العميل — زمن مثبت)", (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  t.mock.timers.setTime(C * 30000);
  assert.equal(generateTotpCode(SECRET, 0), hotpAt(SECRET, C));
  assert.equal(generateTotpCode(SECRET, 1), hotpAt(SECRET, C + 1));
  t.mock.timers.reset();
});

test.after(() => {
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch { /* */ }
});
