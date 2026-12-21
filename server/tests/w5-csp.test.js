"use strict";
/* ============================================================
   W5-ب — عقد CSP المشدد: styleSrc بلا 'unsafe-inline' في الوضع
   الذاتي (index.html بلا سمات style مضمنة ولا <style> محقون —
   كود العميل يعدل عبر CSSOM el.style.* المسموح)، وتبقى مسموحة
   حصرًا عند تفعيل الدخول عبر جوجل لأن أنماط GIS المُحقنة تحتاجها.
   الدليل: ملف CSP حقيقي من helmet عبر securityHeaders بوسيطي مزيفين.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("path");

const SECURITY = path.join(__dirname, "..", "security.js");

function cspDirectives() {
  delete require.cache[require.resolve(SECURITY)];
  const { securityHeaders } = require(SECURITY);
  const headers = {};
  const res = {
    setHeader: (n, v) => { headers[String(n).toLowerCase()] = String(v); },
    removeHeader: () => {},
  };
  securityHeaders({}, res, () => {});
  const csp = headers["content-security-policy"] || "";
  const dirs = {};
  for (const part of csp.split(";").map((s) => s.trim()).filter(Boolean)) {
    const [name, ...vals] = part.split(/\s+/);
    dirs[name] = vals;
  }
  return dirs;
}

test("W5-ب/CSP: الوضع الذاتي — style-src بلا unsafe-inline والسكربتات للنفس حصرًا", () => {
  delete process.env.GOOGLE_CLIENT_ID;
  const d = cspDirectives();
  assert.deepEqual(d["style-src"], ["'self'"],
    "styleSrc صار self حصرًا — السمات الأربع المضمنة نُقلت لأصناف CSS");
  assert.deepEqual(d["style-src-elem"], ["'self'"],
    "لا <style> محقون في كود العميل — فالوضع الذاتي يُغلق العنصر المضمن أيضًا");
  assert.deepEqual(d["script-src"], ["'self'"], "سكربتات النفس حصرًا (M-04 محفوظ)");
  assert.deepEqual(d["connect-src"], ["'self'"], "اتصال النفس حصرًا في الوضع الذاتي");
});

test("W5-ب/CSP: تفعيل جوجل — unsafe-inline لأنماط GIS حصرًا مع أصلها المسموح", () => {
  process.env.GOOGLE_CLIENT_ID = "test-client-id.apps.googleusercontent.com";
  try {
    const d = cspDirectives();
    assert.deepEqual(d["style-src"], ["'self'", "'unsafe-inline'"],
      "أنماط GIS المُحقنة تحتاج unsafe-inline — مسموحة عند التفعيل فقط");
    assert.deepEqual(d["script-src"], ["'self'", "https://accounts.google.com"],
      "أصل GIS الوحيد المسموح خارجيًا (G-1 محفوظ)");
  } finally {
    delete process.env.GOOGLE_CLIENT_ID;
    delete require.cache[require.resolve(SECURITY)];
  }
});
