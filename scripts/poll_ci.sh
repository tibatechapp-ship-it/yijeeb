#!/usr/bin/env bash
# poll_ci.sh <sha> — انتظار اكتمال فحوص الالتزام على fork repo
set -u
REPO="tibatechapp-ship-it/yijeeb"
SHA="${1:?sha}"
TOK="${YIJB_TOKEN:?token env}"
AUTH=$(printf "x-access-token:%s" "$TOK" | base64 -w0)
API="https://api.github.com/repos/${REPO}"
for i in $(seq 1 90); do
  STATUS=$(curl -sS -H "Authorization: Basic ${AUTH}" "${API}/commits/${SHA}/status")
  STATE=$(echo "$STATUS" | python3 -c "import json,sys;print(json.load(sys.stdin).get('state','unknown'))" 2>/dev/null || echo unknown)
  RUNS=$(curl -sS -H "Authorization: Basic ${AUTH}" "${API}/commits/${SHA}/check-runs?per_page=20")
  SUMMARY=$(echo "$RUNS" | python3 -c "
import json,sys
d=json.load(sys.stdin)
rs=[(r.get('name'),r.get('status'),r.get('conclusion')) for r in d.get('check_runs',[]) if r.get('app',{}).get('slug')!='github-pages']
print(' | '.join('%s:%s%s'%(n,s,('/'+c if s=='completed' else '')) for n,s,c in rs))" 2>/dev/null || echo "runs-pending")
  echo "[${i}] state=${STATE} ${SUMMARY}"
  DONE=$(echo "$RUNS" | python3 -c "
import json,sys
d=json.load(sys.stdin)
rs=[r for r in d.get('check_runs',[]) if r.get('app',{}).get('slug')!='github-pages']
print('yes' if rs and all(r.get('status')=='completed' for r in rs) else 'no')" 2>/dev/null || echo no)
  if [ "${DONE}" = "yes" ]; then
    echo "ALL_COMPLETED state=${STATE}"
    exit $([ "$STATE" = "success" ] && echo 0 || echo 1)
  fi
  sleep 20
done
echo "TIMEOUT"
exit 2
