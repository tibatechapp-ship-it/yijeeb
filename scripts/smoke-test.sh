#!/usr/bin/env bash
# اختبار دخاني للتحقق من إصلاحات المراجعة — يعمل على خادم محجوز
set -e
# مراجعة 2026-12 (v4-ط2): بوابة حقيقية — كان السكربت يطبع FAIL ويخرج 0 دائمًا
# (آخر أمر echo ينجح) فCI أخضر حتى مع رجوع إصلاحات أمنية
FAILS=0
BASE="http://127.0.0.1:3199"
# مفاتيح تسجيل حقيقية (نقطة P-256 على المنحنى) — الخادم يرفض الهويات العشوائية
gen_pk() { node -e "const{generateKeyPairSync}=require('crypto');const jwk=generateKeyPairSync('ec',{namedCurve:'prime256v1'}).publicKey.export({format:'jwk'});process.stdout.write(Buffer.concat([Buffer.from([4]),Buffer.from(jwk.x,'base64url'),Buffer.from(jwk.y,'base64url')]).toString('base64'))"; }
PK_A=$(gen_pk)
PK_B=$(gen_pk)
PK_C=$(gen_pk)

echo "--- 1) تسجيل ثلاثة مستخدمين"
TA=$(curl -s -X POST $BASE/api/auth/register -H 'Content-Type: application/json' \
  -d "{\"username\":\"user_a\",\"password\":\"secret123\",\"publicKey\":\"$PK_A\",\"locale\":\"ar\"}" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['token'])")
TB=$(curl -s -X POST $BASE/api/auth/register -H 'Content-Type: application/json' \
  -d "{\"username\":\"user_b\",\"password\":\"secret123\",\"publicKey\":\"$PK_B\"}" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['token'])")
TC=$(curl -s -X POST $BASE/api/auth/register -H 'Content-Type: application/json' \
  -d "{\"username\":\"user_c\",\"password\":\"secret123\",\"publicKey\":\"$PK_C\"}" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['token'])")
echo "tokens: ${TA:0:12}... ${TB:0:12}... ${TC:0:12}..."

echo "--- 2) محتوى الرمز يحمل tv"
python3 - "$TA" <<'EOF'
import json, base64, sys
t = sys.argv[1]
p = json.loads(base64.urlsafe_b64decode(t.split('.')[1] + '=='))
assert 'tv' in p and p['tv'] == 0, p
print("tv claim present:", p['tv'])
EOF

echo "--- 3) قصص: A ينشر، C (بلا محادثة مشتركة) لا يراها، B (بعد إنشاء محادثة) يراها"
CID=$(curl -s -X POST $BASE/api/conversations -H "Authorization: Bearer $TA" -H 'Content-Type: application/json' \
  -d '{"type":"dm","members":["user_b"]}' | python3 -c "import json,sys; print(json.load(sys.stdin)['id'])")
echo "conv id: $CID"
ID_A=$(curl -s $BASE/api/auth/me -H "Authorization: Bearer $TA" | python3 -c "import json,sys; print(json.load(sys.stdin)['user']['id'])")
ID_B=$(curl -s $BASE/api/auth/me -H "Authorization: Bearer $TB" | python3 -c "import json,sys; print(json.load(sys.stdin)['user']['id'])")
# H-04 الجذري: القصة تُنشر بمفاتيح مغلّفة لكل مستلم (المؤلف + دائرة المشتركين)
curl -s -X POST $BASE/api/stories -H "Authorization: Bearer $TA" -H 'Content-Type: application/json' \
  -d "{\"ciphertext\":\"AAAA\",\"iv\":\"BBBB\",\"type\":\"text\",\"wrapped\":[{\"userId\":$ID_A,\"wrapped_key\":\"WK_A\",\"iv\":\"IV_A\"},{\"userId\":$ID_B,\"wrapped_key\":\"WK_B\",\"iv\":\"IV_B\"}]}" > /dev/null
SEEN_C=$(curl -s $BASE/api/stories -H "Authorization: Bearer $TC" | python3 -c "import json,sys; print(len(json.load(sys.stdin)['stories']))")
SEEN_B=$(curl -s $BASE/api/stories -H "Authorization: Bearer $TB" | python3 -c "import json,sys; d=json.load(sys.stdin)['stories']; print(len(d) if (d and d[0].get('wrappedKey')=='WK_B') else 0)")
KEY_LEAK=$(curl -s $BASE/api/stories -H "Authorization: Bearer $TB" | grep -c "WK_A" || true)
echo "stories seen by C (no shared conv) = $SEEN_C ; by B (key matched) = $SEEN_B ; leaked keys to B = $KEY_LEAK"
[ "$SEEN_C" = "0" ] && [ "$SEEN_B" = "1" ] && [ "$KEY_LEAK" = "0" ] && echo "PASS H-04" || { echo "FAIL H-04"; FAILS=$((FAILS+1)); }

echo "--- 4) رسالة زوالية منتهية تُخفى من السجل"
DB_PATH="${DATA_DIR:-/tmp/yijtest}/yijeeb.db"
node -e "
const { DatabaseSync } = require('node:sqlite');
const db = new DatabaseSync(process.argv[1]);
db.prepare('INSERT INTO messages (conversation_id, sender_id, type, ciphertext, iv, ephemeral_ttl, time) VALUES (?,1,?,?,?,2, ?)').run($CID, 'x', 'iv', 12345, Date.now() - 60000);
console.log('inserted expired ephemeral msg');
" "$DB_PATH"
N=$(curl -s $BASE/api/conversations/$CID/messages -H "Authorization: Bearer $TA" | python3 -c "import json,sys; print(len(json.load(sys.stdin)['messages']))")
[ "$N" = "0" ] && echo "PASS H-03 (expired ephemeral hidden)" || { echo "FAIL H-03 ($N messages)"; FAILS=$((FAILS+1)); }

echo "--- 5) تغيير كلمة المرور يبطل الجلسة القديمة"
curl -s -X POST $BASE/api/auth/change-password -H "Authorization: Bearer $TA" -H 'Content-Type: application/json' \
  -d '{"oldPassword":"secret123","newPassword":"newsecret456"}' > /dev/null
OLD=$(curl -s -o /dev/null -w "%{http_code}" $BASE/api/auth/me -H "Authorization: Bearer $TA")
NEW_T=$(curl -s -X POST $BASE/api/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"user_a","password":"newsecret456"}' | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['token'])")
NEW=$(curl -s -o /dev/null -w "%{http_code}" $BASE/api/auth/me -H "Authorization: Bearer $NEW_T")
echo "old token -> $OLD (expect 401) ; new token -> $NEW (expect 200)"
[ "$OLD" = "401" ] && [ "$NEW" = "200" ] && echo "PASS H-05" || { echo "FAIL H-05"; FAILS=$((FAILS+1)); }

echo "--- 6) رؤوس CSP وتخزين sw.js"
HDRS=$(curl -s -I $BASE/ | tr -d '\r')
SCRIPT_SRC=$(echo "$HDRS" | grep -i "content-security-policy" | grep -o "script-src '[^']*'" | head -1)
echo "script-src directive: $SCRIPT_SRC"
echo "$SCRIPT_SRC" | grep -q "'self'" && ! echo "$SCRIPT_SRC" | grep -q "unsafe-inline" && echo "PASS M-04 (no unsafe-inline in scripts)" || { echo "FAIL M-04"; FAILS=$((FAILS+1)); }
SWCC=$(curl -s -I $BASE/sw.js | tr -d '\r' | grep -i cache-control)
echo "sw.js cache-control: $SWCC"
echo "$SWCC" | grep -q "no-cache" && echo "PASS M-03" || { echo "FAIL M-03"; FAILS=$((FAILS+1)); }

# v4-ط2: الخلاصة الفاصلة — أي FAIL يخرج 1 فيُحمرّ CI فعلًا
echo "==================================="
echo "smoke summary: $FAILS فشل"
[ "$FAILS" -eq 0 ] || exit 1
