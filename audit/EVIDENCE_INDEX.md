# فهرس الأدلة — الأوامر والنتائج والاستشهادات (YIJEEB KWAEN-4)

## 1. حالة GitHub عند الفحص (2026-12-20)
| الدليل | الأمر/المصدر | النتيجة |
|---|---|---|
| المستودع والصلاحيات | `GET /repos/tibatechapp-ship-it/yijeeb` (curl + Bearer) | عام؛ default=main؛ صلاحيات التوكن: admin/maintain/push (غير مستخدمة للدمج) |
| PRs | `GET /pulls?state=open` ⇒ صفر مفتوحة؛ `state=all` آخر 15 | PR #44 مدموج 2026-12-20T10:04Z؛ آخر الـ44 كلها مدموجة/مغلقة |
| CI | `GET /actions/runs` | run #186 CI main نجاح؛ CodeQL #129 نجاح؛ #188 نجاح على فرع b9c21ad |
| الالتزامات | `git log --oneline` | 179 التزامًا؛ head main = 95eda71 (Merge PR #44، حزمة 40eb1a7) |
| الفروع | `git branch -a` | 29 فرعًا remote؛ **المهم**: `fix/verified-kwaen4-audit-wave-2026-12-20` = b9c21ad (1 أمام main، 0 خلف) — غير مدموج |

## 2. تنفيذ الاختبارات المحلية (القاعدة رقم 5/7 من التكليف)
| # | الأمر | النتيجة |
|---|---|---|
| E1 | `cd server && npm ci` ثم `npm test` (main@95eda71) | **764/764 pass، 0 fail** (137.9s) — مطابق لادعاء README/trust.html |
| E2 | `node --test tests/verifier-strict.test.js` (ملف مفقود منفردًا على b9c21ad) | «Could not find» + **exit 1** |
| E3 | `node --test tests/address.test.js tests/verifier-strict.test.js` (موجود+مفقود) | **تخطٍ صامت**: tests=13 (ملفات موجودة فقط)، exit 0، لا «Could not find» |
| E4 | `git ls-tree b9c21ad -- server/tests/` + `node -e` عدّ قائمة package.json | 89 ملفًا مرجعيًا، **5 مفقودة من الشجرة**: vault-strength، verifier-strict، socket-acl، prekeys-bundle-ratelimit، account-delete-hygiene |
| E5 | CI run #188 السجلات الخام (تنزيل logs zip، فك، grep) | checkout بـ`--depth=1 origin +b9c21ad…`؛ `npm test` بـ89 مسارًا؛ **ℹ tests 764 pass 764 fail 0** — بلا أي «Could not find» ⇒ التخطي الصامت مؤكد من الطرفين |
| E6 | `git diff main..b9c21ad --stat` | 5 ملفات فقط (fanout/models/verifier/aw/package.json) — **لا ملفات اختبار جديدة** رغم قائمة package.json |
| E7 | الموجة: `npm test` بعد الإصلاحات | **791/791 pass، 0 fail** (exit 0) |
| E8 | الموجة: `npm run lint` | صفر مشاكل (بوابة --max-warnings=0) |
| E9 | الموجة: `npm run coverage` | Lines 89.85% / Branches 73.29% / Functions 90.94% — البوابات (85/70/80) خضراء، exit 0 |
| E10 | الملفات الخمسة الجديدة كلها منفردة | verifier-strict 11/11، socket-acl 5/5، vault-strength 5/5، prekeys-bundle-ratelimit 2/2، account-delete-hygiene 4/4 |

## 3. التحققات الديناميكية (`node -e` — قراءة فقط)
| # | الفرضية | النتيجة |
|---|---|---|
| D1 | المدقق يقبل نوع دليل مجهول (قبل الموجة) | `EvidenceArtifact('totally_fake_kind',…)` ⇒ valid=true، checks=1 — مختلق يمر (AG-001) |
| D2 | معرف موافقة مزور ينفذ (قبل الموجة) | `execute({tool:'task.create'…},'99','FAKE_APPROVAL_NOT_REAL')` ⇒ status=verified والمهمة أُنشئت (AG-004) |
| D3 | مقارنة كلمة مرور على قيمة غير نصية | `encryptValue(key,{evil:1})` ⇒ يخزن «[object Object]» (BK-007) |
| D4 | AAD/إعادة التشغيل في الرتشة | إعادة تشغيل ciphertext لمحادثة أخرى ⇒ رفض GCM؛ إعادة نفس الرسالة بعد استهلاك مفتاحها ⇒ رفض |
| D5 | purge الوكلاء قبل الموجة | «احفظ أن رقم حسابي…» ثم purgeUser ⇒ ذاكرات صفر لكن ledger يحتفظ «تحويل مبلغ سرّي…» (AG-009) |
| D6 | بنية app.js | 237 دالة؛ أطولها connectSocket ≈270 سطرًا؛ 108 addEventListener مقابل 1 removeEventListener |

## 4. الاستشهادات الكودية الجوهرية (مقروءة بعين المنفذ لا نقلًا عن الوكلاء)
| الادعاء | الموضع الذي فتحته بنفسي |
|---|---|
| BK-003 | `server.js` DELETE /api/account (782-830 قبل الموجة): `const googleOnly = !!u.google_sub; if (!googleOnly) {…password…}` |
| BK-001/002/DB-003 | قائمة stmts داخل معاملة الحذف (798-817): لا device_events ولا totp_recovery ولا علم تدوير ولا أيتام |
| DB-005 | `server.js:413-439`: removeMember+deleteGroupKeyForUser+deleteKeyVersionsForUser+setKeyRotationPending بلا BEGIN |
| CR-002 | `app.js:3979-4020,4033-4048,4140-4155`: `wrapGroupKeyForMember(key, priv, m.public_key)` بلا أي فحص عنواني |
| AG-004 | `engine.js:126-131`: `if (decision.requires_approval && approvalId == null)` فقط |
| AG-008 | `ledger.js:10-30`: مفتاح الارتكاز يُولد ويخزن في `store.setMeta("ledger_anchor_key")` نفس القاعدة |
| YJ4-023 | `server.js:1590-1592`: unhandledRejection ⇒ console.error فقط، لا خروج؛ والتعليق في aw.js يدّعي خروجًا |
| DB-012 | `scripts/migrate-db-encryption.js:64-69`: القائمة بلا group_key_versions ولا totp_secret |
| OP-001 | `render.yaml:1-14`: لا autoDeploy:false |
| OP-009 | `scripts/scan-secrets.sh:8`: الأنماط بلا STATS_KEY/YIJEEB_DB_PASSWORD/AKIA/AIza/xox |
| FE-003 | `app.js:4660-4672`: `rtcConfig = [{ urls: ["stun:stun.cloudflare.com:3478"] }]` مع تعليق «بلا خدمات عامة ثابتة» |
| BK-010 | `server.js:336-346`: إنشاء المحادثة يضيف أعضاء بلا فحص public_key مقابل فحص مسار الإضافة (`target has no public key`) |
| bundle route | `server.js:1068+`: `req.query.pk` إلزامي — دليل لاختبار الحد الجديد |

## 5. مخرجات الموجة (فرع fix/kwaen4-final-wave-2026-12-20)
- التزامان: `5be1123` (cherry-pick تحصينات الفرع المعلق b9c21ad) + `4f5756d` (27 إصلاحًا + 27 اختبارًا).
- 27 ملفًا متغيرًا (+1049/−70) — قائمة `git status` في سجل التنفيذ.
- سجلات التشغيل المحفوظة: /tmp/wave-tests.log، /tmp/wave-cov.log، /tmp/yijeeb-tests.log (main 764/764)، /tmp/kwaen4-tests2.log (فرع معلق)، /tmp/ci188-logs/ (سجلات CI الخام).
- **لم يُعدَّل main، لم يُدمج أي PR، لم يُوافق على أي PR، لم تُنفذ أي عملية نشر، لا تغيير على بيانات حقيقية** — كل العمل في clone محلي + فروع جديدة + PR مسودة.

## 7. أدلة الجلسة الثانية — التحقق والدمج (2026-12-20، بإذن المالك)
| # | الأمر/المصدر | النتيجة |
|---|---|---|
| S1 | `npm test` على main@95eda71 (استنساخ جديد) | **764/764 pass، 0 fail، 0 skipped** (137.7s، Node 24.23.0) — إعادة إثبات مستقلة لخط الأساس |
| S2 | worktree على `origin/fix/kwaen4-final-wave-2026-12-20` (e70e0f3) + `npm ci` + `npm test` | **791/791 pass** (144.2s) |
| S3 | نفس الفرع بـ`YIJEEB_DB_PASSWORD=<عبارة تدقيق>` + `npm test` | **791/791 pass** (148.0s) — الوضع المشفر |
| S4 | `npm run lint` على الفرع (بوابة --max-warnings=0) | صفر مشاكل، exit 0 |
| S5 | تدقيق عيّن على diff الفرع (31 ملفًا، +1137/−87) | حارس `peerKeyVerified` في مواضع اللفّ الخمسة (app.js:358,1768,4013,4046,4066,4180)؛ تعليق BK-003 في server.js:818؛ `required_evidence` في 5 عقود أدوات؛ الملفات الاختبارية الخمسة موجودة فعلاً |
| S6 | `GET /pulls/46` + check-runs للرأس e70e0f3 | الفحوصات المطلوبة (e2e/server24/server26) ناجحة؛ CodeQL فاشل من الإعداد الافتراضي للمنصة (OP-019) |
| S7 | سجلات CI run 50623999571 (المحاولة 1) | فشل `server (26)` في اختبار mfa «برمز نافذة ±1» برسالة `invalid 2fa code` — بينما نجح نفس الاختبار في التشغيل الموازي 50624004068 ⇒ عائم زمني (TEST-001)؛ الآلية: `generateTotpCode(secret, offset)` يحسب العداد عند التوليد و`verifyTotp` عند التحقق (نافذة ±1) — تجاوز حد الـ30ث بينهما يُخرج الرمز −1 من النافذة |
| S8 | `POST /actions/runs/50623999571/rerun-failed-jobs` | المحاولة 2: **success** كاملة — الحماية تزال العائق |
| S9 | `PUT /pulls/46/merge` (merge_method=merge) | **merged: true** — merge commit `3c159ab51cfd` في main |
| S10 | `git ls-tree` على رأس فرع audit القديم (da8fa78) | **12 ملفًا فقط** (audit/*.md بلا أي كود) مقابل 339 ملفًا في main ⇒ META-001؛ الدمج كما كان سيحذف المستودع |
| S11 | إعادة بناء الفرع: main@3c159ab + التقارير المحدثة | الشجرة كاملة 339+12 ملفًا؛ PR #45 يصبح «إضافة 12 تقريرًا، صفر حذف» |
| S12 | قراءة حزمة التقارير الـ12 كاملة والتحقق البنيوي | معرّفات فريدة بلا تعارض؛ الإحصاء 75 بندًا متسقًا؛ NOT_VERIFIED/Suspected معلنة صراحة |

## 9. أدلة الموجة الثانية (PR #47 — main@bc85492)
| # | الأمر/المصدر | النتيجة |
|---|---|---|
| W1 | `npm test` على فرع الموجة (16b0d42) | **812/812 pass** (144.9s) — 791 + 21 اختبارًا جديدًا |
| W2 | نفس الفرع بـ`YIJEEB_DB_PASSWORD` + `npm test` | **812/812 pass** (149.2s) — الوضع المشفر |
| W3 | `npm run lint` + `npm run coverage` | lint صفر؛ Lines 89.87% / Branches 73.34% / Functions 90.98% — البوابات خضراء |
| W4 | `node scripts/check-test-files.mjs` (إيجابي) | 91 ملفًا مرجعيًا ↔ 91 على القرص — exit 0 |
| W5 | الحارس سلبيًا: إخفاء ملف مرجعي / ملف يتيم | exit 1 في الحالتين برسائل صريحة — ثم استعادة والتحقق exit 0 |
| W6 | `node --test tests/tofu.test.js` **على كود الموجة الأولى قبل الإصلاح** | فشل اختبار المطابقة (ok=false للمطابق) — إثبات أن العقد يلتقط CR-013 على الكود المعيب نفسه |
| W7 | e2e محليًا على فرع الموجة الأول (بوابة mk الأصلية) | smoke ✓ m1 ✓ token-refresh ✓ origins ✓ — محليًا جميعها خضراء |
| W8 | CI run 50639627244 على 16b0d42 | **e2e فشل مرتين** (smoke.e2e.js:224 — انتظار صدى المرسل 30ث)؛ dump A: `tail=🔒` — صدى المرسل لم يُفك |
| W9 | تشخيص W8 | بوابة mk منعت الكتابة والخزنة مقفلة ⇒ openOwnRatchet بلا mk ⇒ 🔒. عقد «المرسل يرى رسالته» أقوى من بوابة mk ⇒ تضييق البوابة إلى rk فقط (f001945) |
| W10 | e2e محليًا على f001945 | smoke ✓ كاملًا (تسجيل/أجهزة/2FA/رتشة/webxdc/باكفيل) + بوابة rk تعمل (سطر skip في السجل) |
| W11 | CI على f001945 | **e2e ✓ + server (24) ✓ + server (26) ✓ + CodeQL ✓** — كل المطلوب أخضر |
| W12 | `PUT /pulls/47/merge` | **merged: true** — merge commit `bc85492` في main |
| W13 | ADR-011 | سجل الحجز محدث (v8 مستهلك، انزاح v9/v10/v11) + حارس الترقيم محدث — اختباره 2/2 أخضر |

## 10. أدلة التحقق الختامي المستقل (main@e394e0e — بعد PR #48)
| # | الأمر/المصدر | النتيجة |
|---|---|---|
| V1 | `npm test` على استنساخ نظيف لرأس main `e394e0e` | **812/812 pass، 0 fail، 0 skipped** (145.1s) — مطابقة ادعاء §6-ج حرفيًا |
| V2 | `npm run lint` (نفس خطوة CI) | exit 0 — صفر تحذيرات بـ`--max-warnings=0` |
| V3 | check-runs API على `e394e0e` | **5/5 success**: server (24)، server (26)، e2e، android، analyze (CodeQL) |
| V4 | مسح اتساق الحزمة الـ12 | تصحيح 5 صفوف قديمة في DEFECT_REGISTER (اصطلاح الحالة، CR-003، CR-007، DB-017، YJ4-TEST) + إشارة CR-003 في SECURITY_AUDIT + خطأ CR-08→CR-008 + تغطية CR-005/FE-014 في خريطة الطريق — نص فقط بلا أي تغيير كود |
| V5 | فشل CI run 50670605032 (server 26) على PR #49 + تشغيل موازٍ ناجح + 5× محليًا + عينة ×10 (220k) | اختبار التوزيع (zero-metadata.test.js:25) عائم إحصائي: حد ±10% = 4.7σ، المرصود 5.02σ — انحياز بنيوي صفر (أقصى 1.4σ) ⇒ TEST-002 |
| V6 | عقد 6σ في الاختبار + تحقق سلبي (دلو غائب / انحراف 15%) + 3× محليًا | العائم مستحيل عمليًا (< 2e-7/تشغيل) والقدرة على الصيد محفوظة — TEST-002 مُغلق |

## 8. حدود المراجعة المعلنة (ما لم يُمكن اختباره)
1. لا شبكة خارجية ⇒ npm audit حي، TURN حقيقي، UnifiedPush، أثر OOM الديناميكي الكامل (BK-006) — جميعها Suspected/NOT_VERIFIED صراحة.
2. لا متصفح غير Chromium ولا جهاز iOS/Android ⇒ Insertable Streams/Safari/Samsung NOT_VERIFIED.
3. لا منصة نشر حية ⇒ autoDeploy الفعلي وbranch protection وخطط Render — افتراضات موثومة لا حقائق.
4. لا مقارنة vendor bundles بمصادر موثقة ⇒ reproducible-build NOT_VERIFIED.
5. أي رقم أداء في هذه الحزمة إما مدة اختبارات محلية أو غائب تمامًا — لا توقعات أداء مقدمة كنتائج.

## أدلة الموجة الثالثة (W3 — 2026-12-21، مراجعة Gemini + الخطوات المتبقية)

| الدليل | ما يثبته | أمر إعادة التشغيل |
|---|---|---|
| W3-E1 | الحزمة الكاملة خضراء في الوضعين: 842/842 عاديًا و842/842 مشفرة صارمة (YIJEEB_DB_PASSWORD + REQUIRE_ENCRYPTED_DB=1) + lint صفر | `cd server && npm test` ثم `YIJEEB_DB_PASSWORD=... REQUIRE_ENCRYPTED_DB=1 npm test` و`npm run lint` |
| W3-E2 | enc4 مربوط بالسياق: تبديل العمود/المستخدم/الجدول يكسر البصمة؛ enc1 توافق؛ التدوير المزدوج بالعلامة الذاتية | `node --test tests/w3-encryption-contexts.test.js` |
| W3-E3 | منع إعادة استخدام TOTP: نفس الخطوة والأقدم مرفوضان، التالي مقبول، القديم بلا عمود يبدأ التتبع | `node --test tests/w3-totp-reuse.test.js` |
| W3-E4 | الرفع streaming: العقد نفسه، 0600، لا مؤقتات يتيمة عند الانقطاع، رفع متوازٍ محكوم بالحصة الذرية | `node --test tests/w3-uploads-streaming.test.js` |
| W3-E5 | الكوكي HttpOnly: خصائص صارمة، تجديد بالكوكي وحده، دوران، المخادعة بلا كوكي، الخروج يبطل خادميًا (me=401) | `node --test tests/w3-cookie-refresh.test.js` |
| W3-E6 | gk2 AAD: تبديل المحادثة/الإصدار/العضو يكسر البصمة؛ التوافق الخلفي؛ عزل غرض مجموعة/قصة | `node --test tests/w3-groupkey-aad.test.js` |
| W3-E7 | الهوية عبر الخزنة افتراضيًا: لا كتابة نصية للمسار الافتراضي (شرط قبول P1-6)، ترحيل صامت، عبارة أعلى أولوية | `node --test tests/w3-identity-store.test.js` |
| W3-E8 | convListV2 تكافؤ دلالي حرفي + فهارس v9 بخطة EXPLAIN فعلية | `node --test tests/w3-convlist-v2.test.js` |
| W3-E9 | مرآة offsite بالصلاحيات وبلا متغير لا مرآة | `node --test tests/w3-backup-offsite.test.js` |
| W3-E10 | بوابة TLS: توجيه 308 يحفظ المسار، وكيل موثق يمر مع HSTS، التعطيل الافتراضي سليم | `node --test tests/w3-tls-force.test.js` |
| W3-E11 | استهلاك v9 وفق ADR-011: السجل والحارس بالانزاح في نفس الـPR | `node --test tests/migration-guard.test.js` |

## أدلة الموجة الرابعة (W4 — 2026-12-21، إغلاق الثقة المتبقية)

| الدليل | ما يثبته | أمر إعادة التشغيل |
|---|---|---|
| W4-E1 | الحزمة الكاملة خضراء: **850/850** (842 + 8 عقود W4) + lint صفر + i18n/a11y/أسرار بوابات خضراء | `cd server && npm test && npm run lint` ثم `node scripts/check-i18n.js && node scripts/check-a11y.js && bash scripts/scan-secrets.sh` |
| W4-E2 | استنزاف OPK مغلق: مهاجم بلا علاقة 6 محاولات → 3 OPKs حصرًا و`opk_capped:true` والذخيرة تنجو (2/5) والحزمة بـSPK متاحة دائمًا؛ نوافذ الوحدة بالزمن المحقون (زوج/طالب/هدف) | `node --test tests/w4-prekey-guard.test.js` |
| W4-E3 | حراس العضوية والانتماء: تعديل/حذف بعد المغادرة → `not_member` وبلا بث (ضابط غرفة حي قبل المغادرة)؛ `read` بمعرف أجنبي يُتجاهل والقراءة السليمة والتصفير يعملان | `node --test tests/w4-socket-guards.test.js` |
| W4-E4 | **تحقق سلبي موثق**: نفس الاختبارات على كود ما قبل W4 (e70e0f3): المقابس 0/3 فشل كامل، وحارس OPK غائب يفشل تحميلًا — والسلوك القديم لوحظ حيًا (خادم بلا حارس صدر 5/5 OPKs) | نسخ الاختبارات على شجرة ما قبل الموجة وتشغيلها |
| W4-E5 | عقد الأنواع: `listTasks(…, true, …)` يرمي TypeError؛ الاختبار يستخدم null — يعالج فشل 24.11 ضمن مدى engines رغم CI الأخضر على 24.23 | `node --test tests/account-delete-hygiene.test.js` |
| W4-E6 | عبارة الخزنة ≥10: enable/upgrade برفض «weak passphrase (min 10)»، والفتح بعبارات قصيرة خاطئة يبقى «bad passphrase» — عدد الاختبارات في README مُزامن آليًا (850) | `node --test tests/vault.test.js tests/vault-strength.test.js tests/hardening-f5f7.test.js` |

## أدلة الموجة الرابعة — الجزء التشغيلي (W4-C — 2026-12-21)

| الدليل | ما يثبته | أمر إعادة التشغيل |
|---|---|---|
| W4-C1 | إيجار النسخة الواحدة: نسخة ثانية بنفس القاعدة exit 78 برسالة عربية وهوية الحامل؛ الإيجار الميت قابل للاستحواذ؛ SIGTERM يحرر فتقبل إعادة الإقلاع؛ opt-in محفوظ (نسخة بلا متغير تعمل كالسابق) | `node --test tests/w4-instance-lease.test.js` |
| W4-C2 | رفض الإقلاع بلا قرص مثبت: بلا علامة exit 78 برسالة تشرح الخطر والعلاج؛ بعلامة إقلاع طبيعي؛ بلا متغير سلوك قديم | `node --test tests/w4-persistent-disk.test.js` |
| W4-C3 | تمرين الاستعادة الموثق: نسخة كاملة → فك معزول → integrity_check + جداول حرجة → PASS — جُري فعليًا على قاعدة معزولة | `bash scripts/restore-drill.sh "" /path/to/data` |
| W4-C4 | compose يصح إلزاميًا مع خدمة الوكيل الجديدة + حراس الإقلاع في بيئة الخدمة، و.env.example وdeploy.md يشرحان التشغيل خطوة بخطوة | `docker compose config` (على جهاز بـdocker) — مراجعة الملفين مباشرة |
| W4-C5 | إصدار شهادة TLS حقيقية على نطاق حي — **NOT_VERIFIED** بلا بيئة نشر في هذه الجولة (الجانب البرمجي كامل: Caddyfile + FORCE_TLS W3 + docs) | `docker compose --profile tls up` على نطاق حي |
| W5-E1 | R-01 مغلقة: الخرائط تعود لحجم الاستخدام الفعلي بعد انقضاء النوافذ، والسقف fail-closed يرفض الجديد ولا يعاقب الحي المتتبع | `node --test tests/w4-prekey-guard.test.js` |
| W5-E2 | R-02 مغلقة: فشل عابر يُسجل ويتعافى (lease held يبقى)، وانقطاع متجاوز للمهلة يخرج 78 برسالة split-brain من عملية طفل معزولة | `node --test tests/w4-instance-lease.test.js` |
| W5-E3 | البايتات الميتة مغلقة: مولدات isPollEnv/isVoEnv/isVoteEnv بعقد 12 حالة + الفرع مرجعي في renderEnvelope (rg "isPollEnv\|isVoEnv\|isVoteEnv" app/app.js) وai-assist خارج index.html وprecache | `node --test tests/wave1-basics.test.js` |
| W5-E4 | CSP: style-src بلا unsafe-inline ذاتيًا وتبقى مع أصل GIS عند تفعيله — ملف حقيقي من helmet في الوضعين | `node --test tests/w5-csp.test.js` |
| W5-E5 | FLAG_SECURE: الصنف مرتبط بالبيان وسكربت البناء ينقله لمسار الحزمة الفعلية عند التخصيص — بناء CI يترجمه فعليًا (android job)؛ التحقق الجهازي على TWA حي NOT_VERIFIED | `bash -n scripts/build-android.sh && ./gradlew assembleDebug` في CI |
