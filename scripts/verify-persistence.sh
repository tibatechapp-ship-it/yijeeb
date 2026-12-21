#!/usr/bin/env bash
# ============================================================
# مراجعة 2026-12-21 — بقاء البيانات عبر إعادة نشر فعلية (م1):
# مستخدم + محادثة + مرفق على قرص مسمى → حذف الحاوية وإقامة أخرى
# على القرص نفسه → الدخول يعمل، والرمز القديم ما زال صالحًا (سر
# التوقيع بقى على القرص)، وبايتات المرفق تعود كما رفعت.
# الاستخدام: bash scripts/verify-persistence.sh [yijeeb:verify]
# ============================================================
set -euo pipefail
IMG="${1:-yijeeb:verify}"
NAME="yijeeb-verify-persist"
PORT=3203
BASE="http://127.0.0.1:${PORT}"
VOL="yijeeb-verify-data"

fail() { echo "FAIL: $1"; exit 1; }
tok() { node -e "let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>{try{const j=JSON.parse(d);console.log(String(j.$1==null?'':j.$1));if(j.$1==null)process.exit(1)}catch(e){process.exit(1)}})"; }
gen_pk() { node -e "const{generateKeyPairSync}=require('crypto');const jwk=generateKeyPairSync('ec',{namedCurve:'prime256v1'}).publicKey.export({format:'jwk'});process.stdout.write(Buffer.concat([Buffer.from([4]),Buffer.from(jwk.x,'base64url'),Buffer.from(jwk.y,'base64url')]).toString('base64'))"; }

docker rm -f "$NAME" >/dev/null 2>&1 || true
docker volume rm -f "$VOL" >/dev/null 2>&1 || true
docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:3000" -v "${VOL}:/data" "$IMG" >/dev/null
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true; docker volume rm -f "$VOL" >/dev/null 2>&1 || true' EXIT

for _ in $(seq 1 60); do
  curl -sf "$BASE/health" >/dev/null 2>&1 && break
  sleep 0.5
done
H1=$(curl -sf "$BASE/health") || fail "الحاوية الأولى لم تقم"
[[ "$H1" == *'"ok":true'* ]] || fail "الحاوية الأولى لم تقم"

echo "--- 1) إنشاء بيانات حقيقية: مستخدمان + محادثة + مرفق"
PK_A=$(gen_pk); PK_B=$(gen_pk)
TA=$(curl -sf -X POST "$BASE/api/auth/register" -H 'Content-Type: application/json' \
  -d "{\"username\":\"persist_a\",\"password\":\"secret123\",\"publicKey\":\"$PK_A\"}" | tok token) || fail "تسجيل persist_a فشل"
TB=$(curl -sf -X POST "$BASE/api/auth/register" -H 'Content-Type: application/json' \
  -d "{\"username\":\"persist_b\",\"password\":\"secret123\",\"publicKey\":\"$PK_B\"}" | tok token) || fail "تسجيل persist_b فشل"
CID=$(curl -sf -X POST "$BASE/api/conversations" -H "Authorization: Bearer $TA" -H 'Content-Type: application/json' \
  -d '{"type":"dm","members":["persist_b"]}' | tok id) || fail "إنشاء المحادثة فشل"
ATT=$(printf 'YIJEEB-PERSIST-ATTACHMENT-0123456789' | curl -sf -X POST "$BASE/api/attachments?conversationId=$CID" \
  -H "Authorization: Bearer $TA" -H 'Content-Type: application/octet-stream' --data-binary @- | tok id) || fail "رفع المرفق فشل"
MD5_BEFORE=$(curl -sf "$BASE/api/attachments/$ATT" -H "Authorization: Bearer $TA" | md5sum | cut -d' ' -f1)
echo "conv=$CID attachment=$ATT md5=$MD5_BEFORE"

echo "--- 2) إعادة النشر: حذف الحاوية وإقامة أخرى على القرص المسمى نفسه"
docker rm -f "$NAME" >/dev/null
docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:3000" -v "${VOL}:/data" "$IMG" >/dev/null
for _ in $(seq 1 60); do
  curl -sf "$BASE/health" >/dev/null 2>&1 && break
  sleep 0.5
done
H2=$(curl -sf "$BASE/health") || fail "الحاوية بعد إعادة النشر لم تقم"
[[ "$H2" == *'"ok":true'* ]] || fail "الحاوية بعد إعادة النشر لم تقم"

echo "--- 3) التحقق من البقاء"
ME=$(curl -sf "$BASE/api/auth/me" -H "Authorization: Bearer $TA") || fail "الرمز القديم بات غير صالح — سر التوقيع (.jwt_secret) لم يبقَ على القرص المسمى"
[[ "$ME" == *'"id"'* ]] || fail "الرمز القديم بات غير صالح — سر التوقيع (.jwt_secret) لم يبقَ على القرص المسمى"
echo "PASS: الرمز القديم ما زال صالحًا — سر التوقيع بقي على القرص"
TA2=$(curl -sf -X POST "$BASE/api/auth/login" -H 'Content-Type: application/json' \
  -d '{"username":"persist_a","password":"secret123"}' | tok token) || fail "الدخول بعد إعادة النشر فشل — المستخدم لم يبقَ"
NC=$(curl -sf "$BASE/api/conversations" -H "Authorization: Bearer $TA2" | node -e "let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>{const j=JSON.parse(d);const a=Array.isArray(j)?j:(j.conversations||[]);console.log(a.length)})")
[ "$NC" -ge 1 ] || fail "المحادثة اختفت بعد إعادة النشر (عدد=$NC)"
echo "PASS: المستخدم والمحادثة بقيا (conversations=$NC)"
MD5_AFTER=$(curl -sf "$BASE/api/attachments/$ATT" -H "Authorization: Bearer $TA2" | md5sum | cut -d' ' -f1)
[ "$MD5_BEFORE" = "$MD5_AFTER" ] || fail "بايتات المرفق اختلفت بعد إعادة النشر ($MD5_BEFORE → $MD5_AFTER)"
echo "PASS: المرفق عاد ببايته نفسها (md5 مطابق)"

echo "--- 4) تصدير قرص الحاوية لتمرين الاستعادة (P0-9)"
EXPORT_DIR="$(mktemp -d /tmp/yijeeb-vol-export-XXXXXX)"
mkdir -p "$EXPORT_DIR/data"
# docker cp من حاوية مُنشأة فقط يصدّر /data الفارغة في الصورة — الوسيط المسمى
# لا يُثبَّت إلا وقت التشغيل؛ التصدير الصحيح بحاوية عابرة مثبتة على القرص نفسه
docker run --rm --user root -v "${VOL}:/src:ro" -v "${EXPORT_DIR}:/out" "$IMG" \
  sh -c "cp -a /src/. /out/data/ && chmod -R a+rX /out/data && chown -R $(id -u):$(id -g) /out/data"
ls "$EXPORT_DIR/data"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
bash "$ROOT/scripts/restore-drill.sh" "$EXPORT_DIR/drill" "$EXPORT_DIR/data"
rm -rf "$EXPORT_DIR"

echo "==================================="
echo "verify-persistence: البيانات بقيت عبر إعادة نشر فعلية والاستعادة سليمة"
