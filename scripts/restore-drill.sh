#!/usr/bin/env bash
# ============================================================
# P0-9 (OP-003) — تمرين استعادة موثق يجري مرة واحدة (وعلى روتين دوري):
#   1) نسخة كاملة (قواعد + مرفقات) من DATA_DIR الحي عبر backup.js نفسه.
#   2) استعادة في مجلد معزول: فك أحدث نسخة إلى شجرة DATA_DIR بديلة.
#   3) تحقق: PRAGMA integrity_check + وجود الجداول الحرجة + عدّ صفوف db_meta.
#   النجاح يطبع PASS مع العدّ — أي خطأ يطبع FAIL ويخرج غير صفر.
# الاستخدام:
#   bash scripts/restore-drill.sh [مجلد-التمرين] [مجلد-بيانات-المصدر]
#   المصدر افتراضيًا ./data — للتمرين المعزول مرر مجلدًا مؤقتًا أنشأته بـ db.js.
# ============================================================
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DRILL_DIR="${1:-$(mktemp -d /tmp/yijeeb-restore-drill-XXXXXX)}"
SOURCE_DATA_DIR="${2:-$ROOT/data}"

cd "$ROOT"
DRILL_BACKUPS="$DRILL_DIR/backups"
DRILL_RESTORE="$DRILL_DIR/restore"
export BACKUP_DIR="$DRILL_BACKUPS" RESTORE_DIR="$DRILL_RESTORE"
echo "[drill] مجلد التمرين: $DRILL_DIR"
echo "[drill] مصدر البيانات: $SOURCE_DATA_DIR"

# 1) النسخة الكاملة
BACKUP_DIR="$DRILL_BACKUPS" node -e '
  const { backupAll } = require("./server/backup.js");
  const r = backupAll({ dataDir: process.argv[1], backupDir: process.env.BACKUP_DIR, keep: 7 });
  if (!r.ok) { console.error("[drill] FAIL: النسخة لم تكتمل", JSON.stringify(r)); process.exit(1); }
  console.log("[drill] نسخة كاملة:", r.backupDir, "— بنود:", r.results.length);
' "$SOURCE_DATA_DIR"

# 2) الاستعادة في شجرة بديلة
node -e '
  const fs = require("fs"), path = require("path");
  const backupDir = process.env.BACKUP_DIR, restoreDir = process.env.RESTORE_DIR;
  fs.mkdirSync(path.join(restoreDir, "data"), { recursive: true });
  // أحدث نسخة قاعدة: yijeeb.<stamp>.bak — وأحدث مرفقات: uploads.<stamp>.bak
  let dbBak = null, upBak = null, dbStamp = -1, upStamp = -1;
  for (const name of fs.readdirSync(backupDir)) {
    const mDb = name.match(/^yijeeb\.(\d+)\.bak$/);
    const mUp = name.match(/^uploads\.(\d+)\.bak$/);
    if (mDb && Number(mDb[1]) > dbStamp) { dbStamp = Number(mDb[1]); dbBak = name; }
    if (mUp && Number(mUp[1]) > upStamp) { upStamp = Number(mUp[1]); upBak = name; }
  }
  if (!dbBak) { console.error("[drill] FAIL: لا نسخة قاعدة في النسخ الاحتياطي"); process.exit(1); }
  fs.copyFileSync(path.join(backupDir, dbBak), path.join(restoreDir, "data", "yijeeb.db"));
  if (upBak) fs.cpSync(path.join(backupDir, upBak), path.join(restoreDir, "data", "uploads"), { recursive: true });
  console.log("[drill] فُكّت النسخة", dbBak, upBak ? "والمرفقات " + upBak : "");
' 

# 3) التحقق من القاعدة المستعادة
node -e '
  const path = require("path");
  const { DatabaseSync } = require("node:sqlite");
  const dbPath = path.join(process.env.RESTORE_DIR, "data", "yijeeb.db");
  const db = new DatabaseSync(dbPath);
  const ic = db.prepare("PRAGMA integrity_check").get();
  if (!ic || ic.integrity_check !== "ok") { console.error("[drill] FAIL: integrity_check", JSON.stringify(ic)); process.exit(1); }
  const tables = ["users", "conversations", "conversation_members", "messages", "db_meta"].map((t) => {
    const r = db.prepare("SELECT name FROM sqlite_master WHERE type = ? AND name = ?").get("table", t);
    return { t, exists: !!r };
  });
  const missing = tables.filter((x) => !x.exists);
  if (missing.length) { console.error("[drill] FAIL: جداول مفقودة بعد الاستعادة:", missing.map((x) => x.t).join(", ")); process.exit(1); }
  const meta = db.prepare("SELECT COUNT(*) AS c FROM db_meta").get();
  console.log("[drill] integrity: ok — الجداول الحرجة موجودة — db_meta:", meta.c, "صفًا");
  console.log("[drill] PASS — الاستعادة سليمة (تمرين موثق P0-9)");
'

rm -rf "$DRILL_DIR"
echo "[drill] نظف مجلد التمرين"
