#!/usr/bin/env node
// ============================================================
// sign-webxdc.mjs — توقيع/تحقق سجل تطبيقات webxdc المدمجة (M4.3)
// نفس الخوارزمية المعتمدة في app/xdc-sign.js: ECDSA P-256 / SHA-256،
// والحمولة الموقعة: { id, srcHash, permissions(sorted), v: 1 }.
//
// الأوضاع:
//   node scripts/sign-webxdc.mjs gen    — توليد زوج مفاتيح جديد (يطبع PRIV/PUB مرة واحدة)
//   node scripts/sign-webxdc.mjs sign   — توقيع التطبيقات وكتابة app/xdc-registry.json
//                                         (يتطلب WEBXDC_SIGN_KEY = PKCS8 base64)
//   node scripts/sign-webxdc.mjs check  — تحقق صامت: إعادة حساب بصمة مصدر كل تطبيق
//                                         والتحقق بالتوقيع العام (يعمل في CI)
//
// المفتاح الخاص لا يُخزن في المستودع أبدًا — يحفظه المالك خارج الشجرة،
// والمستودع يملك العام + التوقيعات فقط، وإعادة الحساب تُثبت أن ما في
// الشجرة هو ما وُقّع فعلًا (أي تعديل مصدر بلا إعادة توقيع يفشل في CI).
// ============================================================
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import YijXdcSign from "../app/xdc-sign.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const APP_DIR = path.join(ROOT, "app");
const REG_PATH = path.join(APP_DIR, "xdc-registry.json");

// قراءة تطبيقات الطرف الأول من app/webxdc.js (const APPS = { id: { src, permissions } })
// بصياغة سطرية محددة — أي تغيير غير مطابق يرفض صراحة بدل التخمين.
function readApps() {
  const src = readFileSync(path.join(APP_DIR, "webxdc.js"), "utf8");
  const lineRe = /(\w+):\s*\{\s*src:\s*"([^"]+)",\s*icon:\s*"[^"]*",\s*permissions:\s*\[([^\]]*)\]\s*\}/g;
  const apps = {};
  let m;
  while ((m = lineRe.exec(src)) !== null) {
    const perms = m[3].split(",").map((s) => s.trim().replace(/^"|"$/g, "")).filter(Boolean);
    apps[m[1]] = { src: m[2], permissions: perms };
  }
  if (!Object.keys(apps).length) throw new Error("لم يُعثر على تطبيقات مدمجة في app/webxdc.js");
  return apps;
}

function appFile(appSrc) {
  // src على الشكل "/webxdc/<id>/index.html" — يُحل داخل app/
  const f = path.join(APP_DIR, appSrc.replace(/^\//, ""));
  if (!existsSync(f)) throw new Error("ملف التطبيق مفقود: " + appSrc);
  return f;
}

async function srcHashOf(appSrc) {
  const text = readFileSync(appFile(appSrc), "utf8");
  return YijXdcSign.sha256B64(text);
}

// استخراج المفتاح العام الخام (raw P-256) من الخاص (PKCS8) عبر JWK
async function pubFromPriv(pkcs8B64) {
  const priv = await crypto.subtle.importKey("pkcs8", Uint8Array.from(Buffer.from(pkcs8B64, "base64")), { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", priv);
  const raw = new Uint8Array(65);
  raw[0] = 0x04;
  raw.set(Uint8Array.from(Buffer.from(jwk.x, "base64url")), 1);
  raw.set(Uint8Array.from(Buffer.from(jwk.y, "base64url")), 33);
  return Buffer.from(raw).toString("base64");
}

const mode = process.argv[2] || "check";

if (mode === "gen") {
  const kp = await YijXdcSign.genRegistryKeypair();
  console.log("PRIV=" + kp.priv);
  console.log("PUB=" + kp.pub);
  console.log("احفظ PRIV خارج المستودع (المالك حصرًا). PUB يُثبت في سجل التطبيقات.");
  process.exit(0);
}

const apps = readApps();
const ids = Object.keys(apps);

if (mode === "sign") {
  const privB64 = process.env.WEBXDC_SIGN_KEY || "";
  if (!privB64) { console.error("WEBXDC_SIGN_KEY مطلوب في البيئة (PKCS8 base64)"); process.exit(1); }
  const pub = await pubFromPriv(privB64);
  const entries = [];
  for (const id of ids) {
    const app = apps[id];
    const entry = await YijXdcSign.signEntry(privB64, {
      id, srcHash: await srcHashOf(app.src), permissions: app.permissions,
    });
    entries.push({ id: entry.id, srcHash: entry.srcHash, permissions: entry.permissions, sig: entry.sig });
    console.log("وقّع: " + id + "  (" + app.src + ")");
  }
  entries.sort((a, b) => a.id.localeCompare(b.id));
  const reg = { v: 1, pub, entries };
  writeFileSync(REG_PATH, JSON.stringify(reg, null, 2) + "\n", "utf8");
  console.log("سجل التطبيقات الموقّع: " + path.relative(ROOT, REG_PATH));
  process.exit(0);
}

// ---- check (افتراضي — CI) ----
if (!existsSync(REG_PATH)) { console.error("سجل التطبيقات الموقّع مفقود: " + path.relative(ROOT, REG_PATH)); process.exit(1); }
const reg = JSON.parse(readFileSync(REG_PATH, "utf8"));
if (!reg || reg.v !== 1 || typeof reg.pub !== "string" || !Array.isArray(reg.entries) || !reg.entries.length) {
  console.error("سجل تالف"); process.exit(1);
}
const regIds = reg.entries.map((e) => e.id).sort().join(",");
if (regIds !== ids.sort().join(",")) {
  console.error("قائمة التطبيقات في السجل لا تطابق app/webxdc.js: " + regIds + " != " + ids.join(","));
  process.exit(1);
}
// مراجعة 2026-12 (v4-ط9): تثبيت بصمة المفتاح العام — السجل موثوق ذاتيًا (مفتاحه داخل
// الملف الموقوع ذاته)، فاستبدال المفتاح وإعادة التوقيع كان يجتاز الفحص. البصمة المثبتة
// في CI (WEBXDC_PUB_SHA256) تجعل استبدال المفتاح فشلًا صريحًا لا مرورًا أخضر.
{
  const PINNED = process.env.WEBXDC_PUB_SHA256 || "";
  if (PINNED) {
    const { createHash } = await import("node:crypto");
    const actual = createHash("sha256").update(reg.pub).digest("hex");
    if (actual !== PINNED.toLowerCase()) {
      console.error("مفتاح السجل العام لا يطابق البصمة المثبتة (WEBXDC_PUB_SHA256) — استبدال مفتاح + إعادة توقيع مرفوض");
      process.exit(1);
    }
    console.log("بصمة المفتاح العام مطابقة للمثبَّت ✓");
  }
}
let bad = 0;
for (const entry of reg.entries) {
  const app = apps[entry.id];
  const current = await srcHashOf(app.src);
  const permsMatch = JSON.stringify([...entry.permissions].sort()) === JSON.stringify([...app.permissions].sort());
  const verdict = await YijXdcSign.verifyEntry(reg.pub, entry, readFileSync(appFile(app.src), "utf8"));
  const ok = verdict.ok && permsMatch && current === entry.srcHash;
  if (!ok) {
    bad++;
    console.error("فشل التحقق: " + entry.id + " — " + (verdict.reason || "") + (permsMatch ? "" : " | أذونات غير متطابقة") + (current === entry.srcHash ? "" : " | بصمة المصدر تغيرت بلا إعادة توقيع"));
  } else {
    console.log("سليم: " + entry.id + "  (" + entry.permissions.join(", ") + ")");
  }
}
if (bad) { console.error(bad + " مدخلًا فاشلًا"); process.exit(1); }
console.log("سجل webxdc موقّع وسليم — " + reg.entries.length + " تطبيقات");