#!/usr/bin/env bash
# ============================================================
# إثبات إمكانية البناء العامة (M1.1 — القضية #14)
# استنساخ نظيف من المرجع العام → مسح سرّيات → خريطة تراخيص →
# تثبيت واختبارات كاملة → إقلاع حي → أصول عميل تُخدم 200.
# التشغيل: scripts/verify-open-source.sh [رابط أو مسار]  (الافتراضي: مستودع GitHub العام)
# يفشل بلا عتو عند أي خطوة — النجاح يعني: المستودع العام قابل للبناء والتحقق حرفيًا.
# ============================================================
set -euo pipefail
REPO="${1:-https://github.com/tibatechapp-ship-it/yijeeb.git}"
PORT="${PORT:-3311}"
BASE="http://127.0.0.1:${PORT}"
TMP="$(mktemp -d /tmp/yijeeb-oss-XXXX)"
SERVER_PID=""
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true; }
trap cleanup EXIT

echo "== 1) استنساخ نظيف: $REPO"
if [ -d "$REPO" ]; then
  # وضع ما قبل الدفع: محتوى الملفات المتابعة كما هي الآن (بلا غير المتابعة ولا node_modules)
  mkdir -p "$TMP/src"
  git -C "$REPO" ls-files -z | while IFS= read -r -d '' f; do
    mkdir -p "$TMP/src/$(dirname "$f")"
    cp -p "$REPO/$f" "$TMP/src/$f"
  done
  HEAD_SHA="$(git -C "$REPO" rev-parse --short HEAD)-worktree"
  echo "   نسخة شجرة محلية نظيفة (${HEAD_SHA})"
else
  git clone --depth 1 "$REPO" "$TMP/src" >/dev/null 2>&1
  HEAD_SHA="$(git -C "$TMP/src" rev-parse --short HEAD)"
  echo "   clone ok @ ${HEAD_SHA}"
fi

echo "== 2) مسح السرّيات على الاستنساخ النظيف"
bash "$TMP/src/scripts/scan-secrets.sh"

echo "== 3) خريطة التراخيص الموحدة (ADR-001 — تعديل المالك 2026-12-17)"
grep -qi "PROPRIETARY SOFTWARE LICENSE" "$TMP/src/LICENSE"
grep -qi " proprietary" "$TMP/src/server/LICENSE" 2>/dev/null || grep -qiE "proprietary|مملوك" "$TMP/src/server/LICENSE"
test -f "$TMP/src/docs/adr/ADR-001-license-and-governance.md"
if grep -qi "EXCEPTION" "$TMP/src/LICENSE"; then
  echo "FAIL: استثناء AGPL نافذ في LICENSE — البند 8 يجب أن يكون ملاحظة إيقاف (قرار 2026-12-17)" >&2
  exit 1
fi
grep -qi "AMENDMENT NOTE" "$TMP/src/LICENSE"
echo "   LICENSE (رخصة خاصة موحدة) + server/LICENSE + ADR-001 — ولا استثناء AGPL نافذ (البند 8 = ملاحظة إيقاف)"

echo "== 4) تثبيت واختبارات كاملة"
cd "$TMP/src/server"
npm ci --silent >/dev/null 2>&1 || npm ci >/dev/null
npm test 2>&1 | tail -4

echo "== 5) إقلاع حي على :${PORT}"
# exec داخل المجموعة الفرعية حتى يكون $! هو عملية node نفسها — لا أيتام تلهث على CPU
( cd "$TMP/src/server" && exec env PORT="$PORT" node server.js ) >"$TMP/boot.log" 2>&1 &
SERVER_PID=$!
for i in $(seq 1 50); do
  curl -fsS "$BASE/health" >/dev/null 2>&1 && break
  [ "$i" = 50 ] && { echo "health check failed"; cat "$TMP/boot.log"; exit 1; }
  sleep 0.3
done
echo "   /health ok"

echo "== 6) أصول العميل تُخدم 200 (صفحة الإفصاح ووحدة التفريغ ضمنها)"
for p in / /app.js /broadcast.js /asr-local.js /accessibility.html /style.css /manifest.json; do
  CODE="$(curl -s -o /dev/null -w '%{http_code}' "$BASE$p")"
  [ "$CODE" = "200" ] || { echo "   FAIL $p -> $CODE"; exit 1; }
done
echo "   كل الأصول 200"

echo "== PASS — المستودع العام قابل للبناء والتشغيل والتحقق (${HEAD_SHA})"
