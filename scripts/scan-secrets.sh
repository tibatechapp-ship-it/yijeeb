#!/usr/bin/env bash
# فحص آثار الأسرار الشائعة في الملفات المتابعة — يفشل عند العثور على أي منها
# جولة 2026-12 (R2-ث10): توسعة الأنماط — رموز GitHub بأصنافها الأخرى (gho/ghu/ghs/ghr)
# ومفاتيح JWT/VAPID/TURN المسندة قيمًا طويلة (القيمة الحقيقية فقط — التعليقات الموثقة
# في .env.example مثل "# JWT_SECRET=" بلا قيمة لا تطابق النمط)
set -euo pipefail
cd "$(dirname "$0")/.."
if git grep -nE 'gh[psuor]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|VERCEL_TOKEN=[^ ]{10,}|JWT_SECRET=[A-Za-z0-9+/=_-]{16,}|WEB_PUSH_PRIVATE_KEY=[A-Za-z0-9_-]{20,}|RTC_TURN_SECRET=[A-Za-z0-9+/=_-]{16,}|AGENTS_ANCHOR_KEY=[A-Za-z0-9+/=_-]{16,}|BEGIN [A-Z ]*PRIVATE KEY' -- . ':!server/package-lock.json' >/tmp/secret-scan.txt 2>/dev/null; then
  echo "secret-like string found:" >&2
  cat /tmp/secret-scan.txt >&2
  exit 1
fi
echo "no secrets found"
