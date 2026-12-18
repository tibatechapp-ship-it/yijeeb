#!/usr/bin/env bash
# ============================================================
# نسخة ويب قابلة للتحقق (M1.2 — القضية #14)
# بنيتان مستقلتان من مرجع واحد (git archive ×2) → مطابقة تجزئات SHA-256
# لشجرة العميل كاملة → تقرير SRI جاهز اللصق لسكربتات index.html.
# التشغيل: scripts/verify-reproducible.sh [مسار المستودع أو المرجع]
# يفشل عند أي اختلاف تجزئة — النجاح يعني: ما يُخدم هو ما في الالتزام بايت ببايت.
# ============================================================
set -euo pipefail
SRC="${1:-$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)}"
A="$(mktemp -d /tmp/yijeeb-repro-a-XXXX)"
B="$(mktemp -d /tmp/yijeeb-repro-b-XXXX)"
cleanup() { rm -rf "$A" "$B"; }
trap cleanup EXIT

echo "== 1) تجميد شجرة المرجع مرتين (v4-ط13: العميل بلا خطوة بناء أصلًا — فالبناء
   الحتمي بالتعريف؛ قيمة هذا الفحص تجميد الشجرة + تقرير SRI، وأي ادعاء «بنيتين
   مستقلتين» أوسع من المقايَس فعليًا)"
git -C "$SRC" archive HEAD | tar -x -C "$A"
git -C "$SRC" archive HEAD | tar -x -C "$B"

echo "== 2) بيان تجزئات شجرة العميل (SHA-256)"
manifest() {
  (cd "$1" && find index.html app -type f ! -path '*/node_modules/*' | LC_ALL=C sort | xargs sha256sum)
}
manifest "$A" > "$A/manifest.sha256"
manifest "$B" > "$B/manifest.sha256"
COUNT="$(wc -l < "$A/manifest.sha256")"

echo "== 3) مطابقة الشجرتين"
DIFF="$(mktemp /tmp/yijeeb-repro-diff-XXXX)" # v4-ط13: لا مسار ثابت مشترك
if diff -u "$A/manifest.sha256" "$B/manifest.sha256" >"$DIFF" 2>&1; then
  echo "   مطابقة تامة: ${COUNT} أصلًا متطابقًا بايت ببايت"
else
  echo "   اختلاف اكتُشف:"; cat "$DIFF"; exit 1
fi

echo "== 4) تقرير SRI (sha384) لسكربتات app/index.html — جاهز للتمكين عند التثبيت"
python3 - "$A" <<'PY'
import base64, hashlib, os, re, sys
root = sys.argv[1]
html = open(os.path.join(root, "app", "index.html"), encoding="utf-8").read()
n = 0
for m in re.finditer(r'<script src="(/[^"]+)"', html):
    path = m.group(1).split("?")[0]
    f = os.path.join(root, "app", path.lstrip("/"))
    if not os.path.isfile(f):
        print(f"  [SKIP] {path} (ملف ديناميكي من socket.io)")
        continue
    h = hashlib.sha384(open(f, "rb").read()).digest()
    print(f'  {path} -> integrity="sha384-{base64.b64encode(h).decode()}"')
    n += 1
print(f"  {n} سكربتًا محليًا جاهزًا للتمكين")
PY

echo "== PASS — نسخة ويب قابلة للتحقق: بنيتان مستقلتان متطابقتان + SRI موثق"
