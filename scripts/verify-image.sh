#!/usr/bin/env bash
# ============================================================
# مراجعة 2026-12-21 — تحقق تشغيلي من الصورة المبنية نفسها (م2/م3/م4):
# نجاح تشغيل المصدر لا يكشف عيوب الصورة — هذا السكربت يشغّل الصورة المبنية
# ويتحقق عبر HTTP من: الصحة، ورقة الخطوط + ملف خط فعلي (م3)، تسميات
# الوصول المُخدمة (م4)، ربط المنفذ على حلقة المضيف (م2)، وبوابة TLS
# عبر المتغير الممرر YIJEEB_FORCE_TLS (م2). لأي فحص فاشل: خروج غير صفر.
# الاستخدام: bash scripts/verify-image.sh [yijeeb:verify]
# ============================================================
set -euo pipefail
IMG="${1:-yijeeb:verify}"
NAME="yijeeb-verify-img"
PORT=3201
BASE="http://127.0.0.1:${PORT}"

fail() { echo "FAIL: $1"; exit 1; }

docker rm -f "$NAME" >/dev/null 2>&1 || true
docker volume rm -f yijeeb-verify-imgdata >/dev/null 2>&1 || true
docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:3000" -v yijeeb-verify-imgdata:/data "$IMG" >/dev/null
trap 'docker rm -f "$NAME" "${NAME}-tls" >/dev/null 2>&1 || true' EXIT

for _ in $(seq 1 60); do
  curl -sf "$BASE/health" >/dev/null 2>&1 && break
  sleep 0.5
done

echo "--- 1) الصحة من الصورة"
H1=$(curl -sf "$BASE/health") || fail "لم أستلم /health من الصورة المبنية"
[[ "$H1" == *'"ok":true'* ]] || fail "/health لا يرجع ok:true من الصورة المبنية"
echo "PASS: /health"

echo "--- 2) الخطوط عبر HTTP (م3 — كانت تعيد 404 قبل COPY fonts)"
CSS_CODE=$(curl -s -o /tmp/fonts-verify.css -w "%{http_code}" "$BASE/fonts/fonts.css")
[ "$CSS_CODE" = "200" ] || fail "fonts.css رمز $CSS_CODE داخل الصورة"
grep -q "font-face" /tmp/fonts-verify.css || fail "fonts.css المُخدم بلا قواعد @font-face"
FONT_REL=$(grep -o "url('[^']*')" /tmp/fonts-verify.css | head -1 | sed "s|url('\./||;s|')||")
[ -n "$FONT_REL" ] || fail "لم أستخرج اسم ملف خط من fonts.css المُخدم"
FONT_OUT=$(curl -s -o /dev/null -w "%{http_code} %{content_type}" "$BASE/fonts/$FONT_REL")
[[ "$FONT_OUT" == 200\ * ]] || fail "ملف الخط $FONT_REL رمز $FONT_OUT"
echo "PASS: fonts.css + $FONT_REL عبر HTTP ($FONT_OUT)"

echo "--- 3) تسميات الوصول تُخدم من الصورة (م4)"
HTML=$(curl -sf "$BASE/")
# مطابقة bash لا أنبوب: grep -q يغلق الأنبوب مبكرًا فيكسر echo تحت pipefail
[[ "$HTML" == *'aria-label="إرسال الرسالة"'* ]] || fail "زر إرسال الدردشة بلا تسمية في HTML المُخدم من الصورة"
[[ "$HTML" == *'data-i18n-aria="a11yAsstSend"'* ]] || fail "زر إرسال المساعد بلا مفتاح i18n في HTML المُخدم"
echo "PASS: تسميات الإرسال في HTML المُخدم"

echo "--- 4) الربط على حلقة المضيف حصرًا (م2)"
BINDING=$(docker port "$NAME" 3000/tcp)
echo "binding: $BINDING"
[[ "$BINDING" == 127.0.0.1:* ]] || fail "المنفذ منشور على كل الواجهات بدل حلقة المضيف"
echo "PASS: الربط 127.0.0.1 حصرًا — لا وصول مباشر يتجاوز الوكيل"

echo "--- 5) بوابة TLS عبر المتغير الممرر (م2) — 308 من http"
docker rm -f "${NAME}-tls" >/dev/null 2>&1 || true
# سر عشوائي مولّد وقت التشغيل — لا قيم سرية ثابتة في المستودع (بوابة فحص الأسرار)
TLS_SECRET=$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")
docker run -d --name "${NAME}-tls" -p "127.0.0.1:3202:3000" \
  -e YIJEEB_FORCE_TLS=1 -e TRUST_PROXY=1 -e JWT_SECRET="$TLS_SECRET" "$IMG" >/dev/null
for _ in $(seq 1 40); do
  curl -s -o /dev/null "http://127.0.0.1:3202/health" && break
  sleep 0.5
done
TLS_OUT=$(curl -s -o /dev/null -w "%{http_code} %{redirect_url}" "http://127.0.0.1:3202/health")
echo "tls: $TLS_OUT"
[[ "$TLS_OUT" == 308* ]] || fail "YIJEEB_FORCE_TLS=1 لم يوجّه 308 — التمرير للحاوية لا يعمل"
[[ "$TLS_OUT" == *"https://"* ]] || fail "التوجيه 308 بلا هدف https"
echo "PASS: 308 إلى https عبر YIJEEB_FORCE_TLS الممرر من البيئة"

docker rm -f "${NAME}-tls" >/dev/null 2>&1 || true
echo "==================================="
echo "verify-image: كل الفحوص خضراء — الصورة تخدم الصحة والخطوط والتسميات"
