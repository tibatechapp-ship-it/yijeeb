#!/usr/bin/env bash
# فحص آثار الأسرار الشائعة في الملفات المتابعة — يفشل عند العثور على أي منها
# جولة 2026-12 (R2-ث10): توسعة الأنماط — رموز GitHub بأصنافها الأخرى (gho/ghu/ghs/ghr)
# ومفاتيح JWT/VAPID/TURN المسندة قيمًا طويلة (القيمة الحقيقية فقط — التعليقات الموثقة
# في .env.example مثل "# JWT_SECRET=" بلا قيمة لا تطابق النمط)
set -euo pipefail
cd "$(dirname "$0")/.."
if git grep -nE 'gh[psuor]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|VERCEL_TOKEN=[^ ]{10,}|JWT_SECRET=[A-Za-z0-9+/=_-]{16,}|WEB_PUSH_PRIVATE_KEY=[A-Za-z0-9_-]{20,}|RTC_TURN_SECRET=[A-Za-z0-9+/=_-]{16,}|AGENTS_ANCHOR_KEY=[A-Za-z0-9+/=_-]{16,}|STATS_KEY=[A-Za-z0-9+/=_-]{16,}|METRICS_KEY=[A-Za-z0-9+/=_-]{16,}|YIJEEB_DB_PASSWORD=[A-Za-z0-9+/=_-]{8,}|ALERT_WEBHOOK_URL=https://hooks\.[A-Za-z0-9.-]+/[^ ]{20,}|WEBXDC_SIGN_KEY=[A-Za-z0-9+/=_-]{16,}|RTC_TURN_CREDENTIAL=[A-Za-z0-9+/=_-]{8,}|ANDROID_KEYSTORE_PASS=[A-Za-z0-9+/=_-]{8,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|BEGIN [A-Z ]*PRIVATE KEY' -- . ':!server/package-lock.json' ':!.env.example' >/tmp/secret-scan.txt 2>/dev/null; then
  echo "secret-like string found:" >&2
  cat /tmp/secret-scan.txt >&2
  exit 1
fi
echo "no secrets found"
