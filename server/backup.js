"use strict";
/* ============================================================
   نسخ احتياطي متسق لقواعد يجيب (P0-4)
   - VACUUM INTO ينتج نسخة SQLite متماسكة من قاعدة WAL بلا إيقاف الخادم.
   - تحقق من سلامة النسخة (PRAGMA integrity_check) قبل اعتمادها.
   - تدوير النسخ حسب BACKUP_KEEP (الافتراضي 7) لكل قاعدة.
   التشغيل اليدوي:
     DATA_DIR=/data BACKUP_DIR=/data/backups node backup.js
   ============================================================ */
const fs = require("fs");
const path = require("path");
const { DatabaseSync } = require("node:sqlite");

const DBS = ["yijeeb.db", "agents.db"];

function quoteIdent(p) {
  return p.replace(/'/g, "''");
}

function backupDatabase(src, dest) {
  if (!fs.existsSync(src)) return { ok: false, error: "source missing", src };
  const db = new DatabaseSync(src, { readOnly: true });
  try {
    db.exec(`VACUUM INTO '${quoteIdent(dest)}'`);
  } finally {
    try { db.close(); } catch { /* أُغلق */ }
  }
  // تحقق مستقل: النسخة تفتح وسليمة
  const check = new DatabaseSync(dest, { readOnly: true });
  try {
    const r = check.prepare("PRAGMA integrity_check").get();
    if (!r || r.integrity_check !== "ok") {
      try { fs.unlinkSync(dest); } catch { /* */ }
      return { ok: false, error: "integrity check failed: " + (r && r.integrity_check), src, dest };
    }
  } finally {
    try { check.close(); } catch { /* أُغلق */ }
  }
  // P1 (مراجعة 2026-12-20): النسخة تحمل بيانات المستخدمين — صلاحية 0600 كملف القاعدة
  try { fs.chmodSync(dest, 0o600); } catch { /* بعض الأنظمة */ }
  return { ok: true, src, dest, bytes: fs.statSync(dest).size };
}

function rotate(backupDir, base, keep) {
  // الملفات: <base>.<timestamp>.bak — نحتفظ بأحدث `keep`
  const files = fs.readdirSync(backupDir)
    .filter((f) => f.startsWith(base + ".") && f.endsWith(".bak"))
    .map((f) => ({ f, m: fs.statSync(path.join(backupDir, f)).mtimeMs }))
    .sort((a, b) => b.m - a.m);
  for (const old of files.slice(Math.max(1, keep))) {
    try { fs.unlinkSync(path.join(backupDir, old.f)); } catch { /* */ }
  }
}

// P1 (مراجعة 2026-12-20): المرفقات جزء من البيانات — كانت تبقى خارج أي نسخة احتياطية.
// نسخ متسق لمجلد uploads/ (أغلفة مشفرة طرف-لطرف) بصلاحيات 0600 وتدوير بالمجلدات.
function backupUploads({ dataDir, backupDir, stamp = Date.now() }) {
  const srcDir = path.join(dataDir, "uploads");
  if (!fs.existsSync(srcDir)) return { ok: true, skipped: true, files: 0, bytes: 0 };
  const destDir = path.join(backupDir, `uploads.${stamp}.bak`);
  fs.mkdirSync(destDir, { recursive: true, mode: 0o700 });
  let files = 0, bytes = 0;
  for (const name of fs.readdirSync(srcDir)) {
    if (!/^[a-f0-9]{32}\.bin$/.test(name)) continue;
    const s = path.join(srcDir, name);
    const d = path.join(destDir, name);
    fs.copyFileSync(s, d);
    try { fs.chmodSync(d, 0o600); } catch { /* بعض الأنظمة */ }
    files++;
    bytes += fs.statSync(d).size;
  }
  return { ok: true, src: srcDir, dest: destDir, files, bytes };
}

function rotateDirs(backupDir, prefix, keep) {
  const dirs = fs.readdirSync(backupDir)
    .filter((f) => f.startsWith(prefix + ".") && f.endsWith(".bak") && fs.statSync(path.join(backupDir, f)).isDirectory())
    .map((f) => ({ f, m: fs.statSync(path.join(backupDir, f)).mtimeMs }))
    .sort((a, b) => b.m - a.m);
  for (const old of dirs.slice(Math.max(1, keep))) {
    fs.rmSync(path.join(backupDir, old.f), { recursive: true, force: true });
  }
}

function backupAll({ dataDir, backupDir, keep = 7, stamp = Date.now() }) {
  if (!dataDir || !backupDir) throw new Error("dataDir and backupDir are required");
  fs.mkdirSync(backupDir, { recursive: true });
  const results = [];
  for (const name of DBS) {
    const src = path.join(dataDir, name);
    if (!fs.existsSync(src)) continue;
    const base = name.replace(/\.db$/, "");
    const dest = path.join(backupDir, `${base}.${stamp}.bak`);
    const r = backupDatabase(src, dest);
    if (r.ok) rotate(backupDir, base, keep);
    results.push(r);
  }
  // بلا مجلد مرفقات لا يُضاف بند — عقود الاختبارات القائمة على العدد تبقى سليمة
  const up = backupUploads({ dataDir, backupDir, stamp });
  if (up.ok && !up.skipped) { rotateDirs(backupDir, "uploads", keep); results.push(up); }
  const okAll = results.length > 0 && results.every((r) => r.ok);
  // W3: المرآة offsite بعد اكتمال الدورة المحلية — متغير بيئة واحد
  const offsiteEnv = process.env.YIJEEB_BACKUP_OFFSITE_DIR;
  let offsite;
  if (offsiteEnv && okAll) {
    offsite = mirrorOffsite(backupDir, offsiteEnv, stamp);
    if (!offsite.ok) console.error("[backup] offsite mirror failed:", offsite.error);
  }
  return { ok: okAll, at: new Date(stamp).toISOString(), backupDir, offsite, uploads: up.skipped ? undefined : { files: up.files, bytes: up.bytes, dest: up.dest }, results };
}

// W3 (مراجعة Gemini + OP-003 إكمال): مرآة offsite — النسخ على نفس القرص تحمي من
// تلف الملف لا من فقدان القرص. YIJEEB_BACKUP_OFFSITE_DIR ينسخ الناتج (قواعد + مجلد
// المرفقات) إلى وسيط آخر فور اكتمال الدورة، بصلاحيات 0600/0700 نفسها، والفشل
// يُعلن في النتيجة ولا يُسقط نجاح النسخة المحلية (المحلية أولًا، والمرآة أفضل جهد
// معلن — التنبيه عليها بند مراقبة).
function mirrorOffsite(backupDir, offsiteDir, stamp) {
  try {
    fs.mkdirSync(offsiteDir, { recursive: true, mode: 0o700 });
    const suffix = "." + stamp + ".bak";
    let files = 0;
    let bytes = 0;
    for (const name of fs.readdirSync(backupDir)) {
      const s = path.join(backupDir, name);
      const isFile = name.endsWith(suffix) && fs.statSync(s).isFile();
      const isDir = name.startsWith("uploads.") && name.endsWith(".bak") && fs.statSync(s).isDirectory();
      if (!isFile && !isDir) continue;
      const d = path.join(offsiteDir, name);
      if (isFile) {
        fs.copyFileSync(s, d);
        try { fs.chmodSync(d, 0o600); } catch { /* بعض الأنظمة */ }
        files++;
        bytes += fs.statSync(d).size;
      } else {
        fs.mkdirSync(d, { recursive: true, mode: 0o700 });
        for (const f of fs.readdirSync(s)) {
          const sf = path.join(s, f);
          if (!fs.statSync(sf).isFile()) continue;
          const df = path.join(d, f);
          fs.copyFileSync(sf, df);
          try { fs.chmodSync(df, 0o600); } catch { /* بعض الأنظمة */ }
          files++;
          bytes += fs.statSync(df).size;
        }
      }
    }
    return { ok: true, offsiteDir, files, bytes };
  } catch (e) {
    return { ok: false, offsiteDir, error: String((e && e.message) || e) };
  }
}

module.exports = { backupAll, backupDatabase, DBS, mirrorOffsite };

if (require.main === module) {
  try {
    const out = backupAll({
      dataDir: process.env.DATA_DIR || path.join(__dirname, "..", "data"),
      backupDir: process.env.BACKUP_DIR || path.join(process.env.DATA_DIR || path.join(__dirname, "..", "data"), "backups"),
      keep: Number(process.env.BACKUP_KEEP) || 7,
    });
    console.log(JSON.stringify(out, null, 2));
    process.exit(out.ok ? 0 : 1);
  } catch (e) {
    console.error("[backup] failed:", e.message);
    process.exit(1);
  }
}
