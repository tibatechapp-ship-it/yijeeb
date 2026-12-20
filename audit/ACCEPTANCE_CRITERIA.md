# معايير قبول الإصلاحات — YIJEEB
لكل إصلاح (الموجة المنفذة + بنود الخطة): معيار قبول قابل للقياس، الاختبار الذي يفشل قبل الإصلاح وينجح بعده، ودليل الإغلاق المطلوب. القاعدة الثابتة: **لا يُغلق عيب بمراجعة بشرية وحدها** — عقد اختباري دائم إلزامي.

## الموجة المنفذة (fix/kwaen4-final-wave-2026-12-20)
**تحديث الجلسة الثانية**: دُمجت في main@3c159ab (PR #46) بعد إعادة تنفيذ كل معايير القبول القابلة للتشغيل محليًا (791/791 × وضعين، lint، تدقيق عيّن بالgrep على الحرس الخماسي وعقود الأدلة)؛ بنود المنصّي (P0-9/P0-11) تبقى لأصحاب القرار.
| الإصلاح | معيار القبول (قابل للتنفيذ) | الاختبار | دليل الإغلاق |
|---|---|---|---|
| CR-002 تحقق العنوان قبل اللف | لكل استدعاء wrapGroupKeyForMember في app.js: إذا `deriveAddress(pk) !== address` ⇒ لا استدعاء لا إدخال entries؛ grep المواضع الخمسة يظهر الحارس | وحدة `peerKeyVerified` + مراجعة المسارات الخمسة | diff app.js؛ سجل console.warn عند التخطي |
| AG-004 ربط الموافقة | engine.execute بأداة requires_approval: معرف مزور/لا وجود/غير المالك/غير معتمد ⇒ rejected؛ موافقة صاحبها approved/executed ⇒ تنفيذ؛ استخدام مركب يُسجل في ledger | account-delete-hygiene (AG-004) + test_end_to_end (الجدولة الكاملة تعمل) | نتيجة 791/791 |
| AG-002 عقود الأدلة | كل أداة من (kb.write، doc.create، report.generate، export.data، task.create، import.data) ترفض verified بغياب دليلها الواجب | verifier-strict YJ4-002 + test_end_to_end (الأدوات تبقى verified بأدلة حقيقية) | نفس السجل |
| AG-001 مدقق صارم | أي kind خارج القائمة المغلقة ⇒ reason إجباري وvalid=false؛ snapshot بلا row_count رقمي ⇒ رفض؛ receipt بfound:false ⇒ رفض | verifier-strict (11) | نفس السجل |
| BK-001/DB-004 أيتام الحذف | بعد DELETE حساب صاحب DM ذاتي بمرفق: صفر صفوف conversations/messages/attachments + الملف غير موجود في uploads | account-delete-hygiene (التدفق الكامل) | نفس السجل |
| BK-002/DB-001/002 بقايا | بعد الحذف: device_events، totp_recovery، story_keys، totp_secret/totp_enabled ⇒ صفر/NULL | hygiene (التدفق) | نفس السجل |
| DB-003 علم التدوير بعد الحذف | key-state للمجموعة بعد حذف عضو بحذف الحساب ⇒ rotation_pending:true | hygiene | نفس السجل |
| BK-003 تأكيد الحذف | حساب به كلمة مرور + google_sub ⇒ DELETE بلا password ⇒ 400؛ بالـpassword ⇒ 204؛ مسار google_id_token غير المطابق ⇒ 403 | hygiene BK-003 | نفس السجل |
| BK-005 TOCTOU الحصة | بلا await بين فحص الحصة وإدراج الصف؛ فشل كتابة الملف ⇒ محو الصف + 500 | مراجعة بنية + رفع متوازٍ يدوي | diff server.js |
| DB-007 صلاحية المرفقات | `stat` أي ملف جديد في uploads ⇒ 0600 | مراجعة بنية (mode في writeFile) | diff |
| DB-005 ذرية إزالة العضو | الفشل بين العبارات ⇒ ROLLBACK والحالة كما كانت؛ العضو الموجود مسبقًا في موافقة غرفة ⇒ 409 بلا أثر | مراجعة بنية + سباق يدوي | diff |
| DB-006 علم التدوير عند الإضافة | بعد إضافة عضو بلا لف فوري: key-state.rotation_pending=true | مراجعة بنية + مسار يدوي | diff |
| BK-006 سقف التصدير | تصدير يتجاوز 24MB ⇒ استجابة ≤ السقف + `truncated:true`، RSS العملية ثابت | قياس يدوي وفق PERFORMANCE §5 | سجل قياس |
| BK-008 حد bundle | 121+ نداء bundle/دقيقة لكل IP ⇒ 429 | prekeys-bundle-ratelimit (2) | نفس السجل |
| BK-010/014/011 | DM بلا مفتاح طرف ⇒ 400؛ /api/x مجهول ⇒ JSON 404؛ موافقة عضو قائم ⇒ 409 | مراجعة بنية + مسار يدوي | diff |
| AG-006 claim الجدولة | dueSchedules تُطالب ذريًا؛ العالقة >10 دقائق تعود pending؛ بلا `"sched_"` مصطنعة | test_end_to_end (الجدولة تعمل) + مراجعة | سجل 791 |
| AG-007/008 أسرار تلقائية | compose fresh ⇒ agents.db أعمدة `enc1:` + ملفا `.db_password`/`.agents_anchor_key` بصلاحية 0600 | تشغيل compose fresh يدوي | لقطة terminal |
| AG-009 تحوير سجل المحذوف | بعد purge: صفر سلاسل من محتوى المستخدم، actor≠uid، verifyIntegrity().ok=true | hygiene (AG-009) | نفس السجل |
| FE-001 حارس الرندر | openConversation/loadOlder: بعد كل await حارس `state.activeConv !== conv` | مراجعة بنية + smoke e2e يعمل | diff + e2e أخضر |
| FE-003 فشل مغلق STUN | بلا خوادم ICE ذاتية ⇒ rtcConfig=[]؛ grep لا يجد cloudflare | مراجعة + grep | diff |
| FE-004 esc() | grep `innerHTML` مع `${t(` ⇒ صفر (كلها `${esc(t(`) | grep في CI المستقبلي (P0-10 امتداد) | grep نتيجة |
| FE-013 مسح الخروج | بعد leaveApp: state.convs فارغة، mLedger/mCatalog/gidx/reactStore مفرغة، identityLockPass=null | مراجعة بنية | diff |
| OP-001..010 تشغيلية | autoDeploy:false موجود؛ dependabot 4 تباينات؛ scan-secrets يمسك عينات الأنماط الجديدة؛ .env* مهملة و.env.example متتبعة؛ compose فيه cap_drop/limits/BACKUP_DIR | تشغيل scan-secrets على ملفات عينات + `docker compose config` | لقطات |
| DB-012 سكربت التشفير | القائمة والتحقق يشملان group_key_versions وtotp_secret | مراجعة + تشغيل على قاعدة بذرة قديمة | لقطة سكربت |
| AG-010/CR-012/YJ4-023 توثيق | trust.html يذكر الوكلاء وبياناتهم؛ ratchet.md §4 يطابق الخزنة الافتراضية؛ aw.js بلا ادعاء غير منفذ | مراجعة نصية | diff |
| YJ4-TEST الملفات الخمسة | package.json.test يشير لـ89 ملفًا كلها موجودة؛ 791/791 | `node -e` عدّ + npm test | /tmp/wave-tests.log |

## الموجة الثانية (PR #47 — مدموجة main@bc85492)
| الإصلاح | معيار القبول | الاختبار | دليل الإغلاق |
|---|---|---|---|
| CR-013 | الحارس يعيد true للمطابق وfalse للمخالف عبر deriveAddress الحقيقي async؛ لا مقارنة مزامنة في app.js؛ كل المواضع الخمسة + فتح DM بـawait | `tests/tofu.test.js` (8) — **يفشل على كود الموجة الأولى** | W6 في EVIDENCE_INDEX §9 |
| P1-2 TOFU | DM بعنوان لا يشتق من مفتاحه ⇒ لا تأسيس + `ratchetEstablishFailed` + تحذير مرئي | توحيد عبر YijTofu + مراجعة مسار openConversation | diff app.js |
| P1-1 الفهارس | `PRAGMA user_version=8` + الفهارس الثلاثة موجودة + EXPLAIN يظهر USING INDEX في المسارات الأربعة | `tests/migration-v8-indexes.test.js` (4) | نفس الملف |
| P0-10 الحارس | ملف مرجعي مفقود ⇒ exit 1؛ ملف يتيم ⇒ exit 1؛ المطابقة الكاملة ⇒ exit 0 | تشغيل يدوي ثلاثي الاتجاهات | W4/W5 |
| TEST-001 | عقد نافذة ±1 بعدّادات ثابتة بلا ساعة حائط + نواقل RFC على نفس الترميز | `tests/totp-window.test.js` (9) | نفس الملف |
| CR-007 جزئي | rk لا يُكتب نصًا خارج الخزنة؛ صدى المرسل يعمل بخزنة مقفلة | smoke.e2e كامل (W10) + سطر skip | W10 |

## بنود P0/P1 المتبقية (معايير مسبقة)
- **P0-9 استمرارية البيانات**: blueprint يقلع بخطة starter+disk؛ اختبار استعادة من نسخة offsite نجح مرة موثقة؛ حساب تجريبي ينجو redeploy.
- **P0-10 حارس قائمة الاختبارات**: حذف ملف اختبار عمدًا على فرع تجريبي ⇒ CI أحمر برسالة «missing test file».
- **P0-11 TLS**: `docker compose up` fresh ⇒ endpoint عبر HTTPS فقط، أو رفض إقلاع/تحذير فادح موثق.
- **P1-1 الفهارس**: EXPLAIN QUERY PLAN لاستعلامات (اتصال WS، presence، حذف حساب) يظهر `USING INDEX` للفهارس الثلاثة.
- **P1-2 TOFU آلي**: اختبار وحدة يرفض فتح DM بمفتاح لا يشتق منه العنوان؛ UI يظهر شارة تحذير.
- **P1-4 mk-log**: grep `yijeeb-dr-mk` في localStorage بعد جلسة بخزنة مقفلة ⇒ صفر مفاتيح.
- **P1-5 رموز الجلسة**: Playwright يثبت أن `localStorage.getItem("yijeeb_refresh")` ⇒ null مع بقاء دورة التجديد ناجحة.
- **P1-6 هوية مشفرة**: اختبار يفشل إذا كُتب myKeypair نصيًا في الوضع الافتراضي.
- **P1-8 موافقات يتيمة**: kill -9 بين القرار والتنفيذ ⇒ العنصر قابل للتنفيذ بعد العودة دون إعادة قرار.
- **P1-11 حارس scale**: تشغيل نسختين عمدًا ⇒ الثانية ترفض برسالة صريحة ولا تبدأ sockets.
- **P1-13 سلسلة التوريد**: `npm audit` في CI يفشل على المسارات القابلة للوصول؛ lockfile خالٍ من negotiator<0.6.4 أو معفي بوثيقة.

## قاعدة القياس البنيوية للإصلاحات غير القابلة للاختبار الديناميكي هنا
(بنود التشغيل/a11y/العميل المرئي): دليل الإغلاق = لقطة تشغيل + checklist بندية + إدراج الفحص في CI المستقبلي (check-a11y موسع، grep حارس) — بلا اعتماد على «أعده صحيحًا».
