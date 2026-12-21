#!/bin/sh
# ============================================================
# يجيب — نقطة دخول حاوية Docker
# يولّد JWT_SECRET مرة واحدة ويحفظه في مجلد البيانات المثبَّت
# ============================================================
set -e

DATA_DIR="${DATA_DIR:-/data}"
export DATA_DIR
mkdir -p "$DATA_DIR"

if [ -z "$JWT_SECRET" ]; then
  if [ -f "$DATA_DIR/.jwt_secret" ]; then
    JWT_SECRET="$(tr -d ' \n\r' < "$DATA_DIR/.jwt_secret")"
  else
    JWT_SECRET="$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")"
    printf '%s' "$JWT_SECRET" > "$DATA_DIR/.jwt_secret"
    echo "› وُلِّد سر جلسة جديد وحُفظ في: $DATA_DIR/.jwt_secret"
  fi
  # إصلاح L-05: صلاحيات قراءة للمالك فقط — ملف السر ليس للجميع
  chmod 600 "$DATA_DIR/.jwt_secret" 2>/dev/null || true
  export JWT_SECRET
fi

# KWAEN-4 (AG-007/AG-008): أسرار التشفير خارج القرار البشري المنسي —
# على بيانات جديدة (بلا قواعد) تُولَّد مرة وتُحفظ 0600 في /data:
# YIJEEB_DB_PASSWORD = تشفير أعمدة القاعدة وagents.db أثناء السكون
# AGENTS_ANCHOR_KEY  = ختم ارتكازات سجل تدقيق الوكلاء خارج القاعدة نفسها
# مراجعة 2026-12-21 (التحقق التشغيلي): إعادة النشر على قرص دائم كانت تهوي —
# الإقلاع الأول يولّد السر ويشفّر القاعدة، والثاني حذّر فقط بلا إعادة تحميل
# ففتح db.js قاعدة مشفرة بلا مفتاح ورمى (fail-closed). النمط الآن مثل
# JWT_SECRET أعلاه: الملف المحفوظ يُعاد قراءته في كل إقلاع.
# قواعد قائمة بلا سر تبقى كما هي (توافق) مع تحذير صريح في السجل.
if [ -z "$YIJEEB_DB_PASSWORD" ]; then
  if [ -f "$DATA_DIR/.db_password" ]; then
    YIJEEB_DB_PASSWORD="$(tr -d ' \n\r' < "$DATA_DIR/.db_password")"
    echo "› أُعيد تحميل سر تشفير القاعدة من: $DATA_DIR/.db_password"
    export YIJEEB_DB_PASSWORD
  elif [ -f "$DATA_DIR/yijeeb.db" ]; then
    echo "› تحذير (AG-007): قاعدة قائمة بلا YIJEEB_DB_PASSWORD — أعمدة حساسة نص صريح على القرص."
    echo "  للتفعيل على قاعدة قائمة: scripts/migrate-db-encryption.js مع كلمة مرور موثقة."
  else
    YIJEEB_DB_PASSWORD="$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")"
    printf '%s' "$YIJEEB_DB_PASSWORD" > "$DATA_DIR/.db_password"
    chmod 600 "$DATA_DIR/.db_password" 2>/dev/null || true
    echo "› وُلِّد سر تشفير القاعدة وحُفظ في: $DATA_DIR/.db_password (0600)"
    export YIJEEB_DB_PASSWORD
  fi
fi
if [ -z "$AGENTS_ANCHOR_KEY" ]; then
  if [ -f "$DATA_DIR/.agents_anchor_key" ]; then
    AGENTS_ANCHOR_KEY="$(tr -d ' \n\r' < "$DATA_DIR/.agents_anchor_key")"
    echo "› أُعيد تحميل مفتاح ارتكاز الوكلاء من: $DATA_DIR/.agents_anchor_key"
    export AGENTS_ANCHOR_KEY
  elif [ -f "$DATA_DIR/agents/agents.db" ] && [ ! -f "$DATA_DIR/.agents_anchor_key" ]; then
    echo "› تحذير (AG-008): agents.db قائمة ومفتاح الارتكاز داخلها (meta) — مرر AGENTS_ANCHOR_KEY خارجيًا للتحصين الكامل."
  else
    AGENTS_ANCHOR_KEY="$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")"
    printf '%s' "$AGENTS_ANCHOR_KEY" > "$DATA_DIR/.agents_anchor_key"
    chmod 600 "$DATA_DIR/.agents_anchor_key" 2>/dev/null || true
    echo "› وُلِّد مفتاح ارتكاز سجل الوكلاء وحُفظ في: $DATA_DIR/.agents_anchor_key (0600)"
    export AGENTS_ANCHOR_KEY
  fi
fi

cd /opt/yijeeb/server
exec node server.js
