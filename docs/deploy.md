# دليل نشر يجيب — Docker + TURN ذاتي

> الهدف: تشغيل نسخة إنتاجية كاملة (التطبيق + خادم TURN) على أي خادم Linux في دقائق،
> بمصادقة TURN دورية آمنة — بلا اعتماديات ثابتة وبلا خدمات عامة.

## 1) المكوّنات

| الخدمة | الدور | المنافذ |
|---|---|---|
| `yijeeb` | الخادم + الواجهة + الوكلاء + SQLite | 3000 (TCP — مربوط على `127.0.0.1` داخل المضيف فقط) |
| `coturn` | تمرير وسائط WebRTC عند فشل الاتصال المباشر | 3478 (UDP+TCP) + 49160–49200 (UDP) |

الوسائط نفسها مشفرة **DTLS-SRTP طرف-لطرف** — coturn ينقل حزمًا مشفرة لا يفكها.

## 2) التشغيل السريع

```bash
git clone <repo-url> yijeeb && cd yijeeb
cp .env.example .env

# ولّد السرين الإلزاميين:
JWT_SECRET=$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")
TURN_SECRET=$(node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))")
# حرّر .env وضع:
#   JWT_SECRET=...            (سر توقيع الجلسات)
#   RTC_TURN_SECRET=...       (سر TURN — نفسه يُحقن في coturn تلقائيًا)
#   TURN_DOMAIN=example.com   (نطاق الخادم)
#   RTC_TURN=turn:example.com:3478?transport=udp,turns:example.com:5349?transport=tcp

docker compose up -d --build
curl -s http://127.0.0.1:3000/health   # {"ok":true,...}
```

> إن لم تُعرّف `RTC_TURN_SECRET` فستعمل الخدمتان على سر افتراضي — غيّره قبل النشر
> العام أو احذف خدمة `coturn` من `docker-compose.yml`.

## 3) كيف تعمل مصادقة TURN الدورية (TURN REST API)

1. العميل يطلب `GET /api/rtc/config` (مصادق JWT).
2. الخادم يوقّع: `username = "<unix-expiry>:<userId>"` و
   `credential = base64(HMAC-SHA1(RTC_TURN_SECRET, username))` —
   مدة افتراضية 6 ساعات (`RTC_TURN_TTL`، حد أدنى 300 ثانية).
3. العميل يقدّم الاعتماديات لـ coturn، الذي يتحقق من التوقيع بنفس السر عبر
   `--use-auth-secret`. **سر TURN لا يغادر الخادم قط**، وانتهت المدة فانتهت الاعتماديات.

## 4) جدار الحماية

```bash
ufw allow 3478/udp && ufw allow 3478/tcp
ufw allow 49160:49200/udp
```

> منفذ التطبيق 3000 مربوط على `127.0.0.1:3000` في `docker-compose.yml` (مراجعة
> 2026-12-21): الوكيل العكسي على المضيف يصل إليه، ولا يوجد وصول مباشر من الإنترنت
> يتجاوز الوكيل — فلا حاجة لقاعدة `ufw` له أصلاً. للسماح المتعمد بالوصول المباشر
> أعد `"3000:3000"` في compose مع قاعدة تقييدية. منافذ TURN علنية بقصد (ريليه الوسائط).

> نفاذ خادم الحاويات يحتاج الوحدات: `br_netfilter` عادةً مفعّل افتراضيًا؛
> عند مشاكل التمرير تأكد من `net.ipv4.ip_forward=1`.

## 5) TLS / عكس الوكيل

- **تطبيقك**: ضع nginx/Caddy أمام المنفذ 3000 مع `wss://` (WebSocket مطلوب للمكالمات).
  Caddy يفي تلقائيًا مع `yijeeb.example.com { reverse_proxy 127.0.0.1:3000 }`.
- **حدد ثقة البروكسي (`TRUST_PROXY`)**: عدد القفزات بين الخادم وأول عميل حقيقي —
  nginx واحد أمام الحاوية = `1`، شبكة توصيل ثم nginx = `2` (المسموح `0`..`5` و`true`
  بمعنى `1`، وقيمة غير صالحة توقف الإقلاع في الإنتاج). خلف بروكسي بلا ضبط تصبح
  عدادات حد المعدل عالمية (قفل شامل لكل العملاء)، وبلا بروكسي اتركه فارغًا —
  أي ترويسة X-Forwarded-* واصلة حينها تُهمل وتُعد في `/metrics`. التفصيل في `.env.example`.
- **TURN بميناء مشفّر** (اختياري): أضف شهادة لـ coturn (`turnserver.conf` مع
  `--cert`/`--pkey`) واعرض `turns:...:5349?transport=tcp` في `RTC_TURN`.

## 6) التحقق بعد النشر

| الفحص | الطريقة | المتوقع |
|---|---|---|
| الصحة | `curl /health` | `{"ok":true}` |
| إعدادات ICE | دخول → مكالمة، أو `GET /api/rtc/config` بمصادقة | `mode:"turn-ephemeral"` واعتماديات دورية |
| TURN فعلي | صفحة اختبار ICE (مثل `webrtc.github.io/samples` trickle-ice) بعنوان turn: | مرشح `relay` يظهر |
| المراقبة | `curl "/metrics?key=METRICS_KEY"` | عدّادات مجهولة |
| النسخ الاحتياطي | `BACKUP_DIR=/data/backups` | ملفات `VACUUM INTO` يومية |

## 7) بديل بلا Docker (systemd)

```bash
# تحقق تشغيلي بعد التشغيل (نقطة الإعدادات + التوقيع + وصول UDP):
#   BASE=https://<نطاقك> TOKEN='<رمز مستخدم>' RTC_TURN_SECRET='<السر>' \
#     ./scripts/verify-turn.sh
sudo apt install -y coturn && sudo systemctl enable --now coturn
# /etc/turnserver.conf:
#   realm=example.com
#   use-auth-secret
#   static-auth-secret=<نفس RTC_TURN_SECRET>
#   min-port=49160\nmax-port=49200\nno-multicast-peers\nno-cli
cd yijeeb/server && npm ci --omit=dev
NODE_ENV=production JWT_SECRET=... DATA_DIR=/var/lib/yijeeb PORT=3000 \
  node server.js   # أو وحدة systemd تعيد التشغيل تلقائيًا
```

## 8) تطبيق أندرويد (TWA) — ربط النطاق

حزمة الأندرويد في `android/` تتحقق من ملكية النطاق عبر `/.well-known/assetlinks.json`
الذي يقدمه الخادم ديناميكيًا (البناء والتوقيع والتحقق: [docs/android.md](android.md)):

```bash
# في .env:
ANDROID_PACKAGE_NAME=app.yijeeb.twa
ANDROID_CERT_FINGERPRINTS=AA:BB:..:FF,11:22:..:99   # بصمات SHA-256 مفصولة بفواصل

# ثم أعد النشر وتحقق:
curl -s https://<نطاقك>/.well-known/assetlinks.json | python3 -m json.tool
```

- بلا تهيئة يعيد الملف `[]` (JSON صالح دائمًا — لا 404).
- مدة التخزين ساعة واحدة، فتدوير الشهادة ينتشر بسرعة.
- أضف بصمة المفتاح الخاص وبصمة Play App Signing معًا عند النشر على Play.

## 9) مرجع متغيرات البيئة

انظر `.env.example` — يغطي: `PORT`، `DATA_DIR`، `JWT_SECRET`، Web Push،
`STATS_KEY`/`METRICS_KEY`، النسخ الاحتياطي (`BACKUP_*`)، الوكلاء (`AGENTS_*`)،
الـRTC (`RTC_STUN`/`RTC_TURN`/`RTC_TURN_SECRET`/`RTC_TURN_TTL`)،
والأندرويد (`ANDROID_PACKAGE_NAME`/`ANDROID_CERT_FINGERPRINTS`)،
وسقف الأجهزة (`DEVICE_LIMIT` — افتراضي 20، تجاوزه يُبطّل الأقدم استخدامًا).


## 8) المراقبة والتنبيهات (P1-5)

- `GET /health` — فحص حيّ خفيف (بدون مفتاح)؛ مخصص لفحوص المنصة.
- `GET /health/deep?key=METRICS_KEY` — فحص عميق: سلامة `PRAGMA integrity_check`،
  حجم قاعدة البيانات، ذاكرة العملية، المساحة الحرة، نسبة أخطاء 5xx. يعيد
  `{"ok": bool, "checks": [...]}` — اربطه بمراقب خارجي (UptimeRobot وغيره).
- `GET /metrics?key=METRICS_KEY` — عدّادات تشغيل (طلبات، رسائل، مقابس، أخطاء).
- **حلقة تنبيهات داخلية**: كل دقيقة (قابلة للضبط `ALERT_INTERVAL_MS`) تفحص
  الحدود نفسها وتُنبّه عبر `ALERT_WEBHOOK_URL` (Slack/Discord/أي JSON POST)
  وبسجل منظّم. تهدئة لكل سبق (`ALERT_COOLDOWN_MS`) تمنع الإغراق.
  لتعطيل الحلقة: `ALERTS_ENABLED=0`.
- قاعدة عامة: وجّه فحص المنصة إلى `/health` وفحص العمق للجدولة الدورية.


## القرص الدائم والاستعادة وحارس النسخة الواحدة (W4 — P0-9/P0-11/P1-11)

### القرص الدائم (OP-002)
- compose يوصل قرصًا مسمّى `yijeeb-data` على `/data` — بقاء كامل عبر إعادة النشر.
- على منصات القرص الرقيق: فعّل الحارس بعد الترقية إلى قرص دائم:

```bash
docker compose exec yijeeb touch /data/.yijeeb-persistent-disk
# ثم في .env:
YIJEEB_REQUIRE_PERSISTENT_DISK=1
```

الإقلاع بلا العلامة يُرفض برمز 78 مع رسالة تفسر الخسارة والعلاج — لا فقدان بيانات صامت.

### تمرين الاستعادة الموثق (OP-003)
```bash
bash scripts/restore-drill.sh            # مصدر افتراضي ./data
bash scripts/restore-drill.sh "" /path/to/live-data   # مصدر محدد
```
التمرين: نسخة كاملة (قواعد + مرفقات) → فك في مجلد معزول → `PRAGMA integrity_check`
+ وجود الجداول الحرجة → يطبع `PASS`. أجره مرة عند الإعداد ودوريًا مع النسخ الدوري.
للمرآة خارج القرص: `YIJEEB_BACKUP_OFFSITE_DIR` (W3) على وسيط ثانٍ فعلًا.

### TLS إلزامي في المسار الذاتي (OP-005)
```bash
# في .env:
YIJEEB_DOMAIN=chat.example.com
YIJEEB_FORCE_TLS=1          # توجيه 308 + HSTS خادميًا (W3) — يُمرَّر للحاوية عبر compose (مراجعة 2026-12-21)
docker compose --profile tls up -d
```
الوكيل يصدر شهادة تلقائيًا ويوكّل إلى `yijeeb:3000` داخليًا (deploy/Caddyfile).
اضبط `TRUST_PROXY=1` (قفزة وكيل واحدة) حتى تصل عناوين العملاء الصحيحة للحدود والسجلات.

### حارس النسخة الواحدة (OP-013/AR-1)
`YIJEEB_INSTANCE_LEASE=1` (افتراضي في compose): نسخة ثانية على نفس القاعدة تُرفض
برمز 78 مع هوية الحامل. الإيجار في `db_meta` بمهلة 90 ثانية ونبضة كل 30 — الانهيار
لا يحبس (الاستحواذ على الإيجار الميت مشروع)، وSIGTERM يحرر فتقبل إعادة الإقلاع فورًا.
الخروج غير المتوقع ثم الإقلاع خلال المهلة يعمل أيضًا (الإيجار القديم لم ينته بعد —
انتظر انقضاء المهلة أو أزل القيد بعد فهم مخاطرة نسختين على الحالة الذاكرية).
