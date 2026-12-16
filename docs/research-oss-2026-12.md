# الجولة البحثية — دروس المشاريع مفتوحة المصدر على مخرجات ن1..ن12 (2026-12)

> الالتزام الدائم من خطة المشروع: «عمل بحث شامل عن كل نقطة بالمشاريع مفتوحة المصدر لتقوية وتحديثها».
> هذه الجولة تنفذه: كل بند من الخطة الاثنا عشر + امتدادات الأمن من جولات المراجعة قُرن بمشروع مرجعي حقيقي،
> واستُخلص الزبدة القابلة للتنفيذ فوق الحاوية المشفرة نفسها — وكل زبدة نفذت بتحكم إيجابي (اختبار يثبت العيب القديم ثم الإصلاح).

## 1) المنهجية

ثلاث قواعد حكمت الجولة:

1. **مصادر حقيقية لا شائعات**: كل درس مستند إلى وثيقة أو مواصفة أو كود منشور (Signal، MLS/RFC، Matrix، ZRTP، Threema، AWS Encryption SDK، Lucene، OWASP) — والمصادر مذكورة في القسم 5.
2. **الخادم يبقى أعمى**: أي درس يتطلب أن يرى الخادم محتوى أو يلف مفتاحًا رُفض. التدوير المضمون مثال الحد الأدنى الصحيح: الخادم يرفع *علمًا* لا يلف *مفتاحًا*.
3. **الزبدة بتحكم إيجابي**: كل تحسين مرافق له اختبار يثبت أن العيب القديم كان ممكنًا فعلًا قبل الإصلاح (نمط جولات المراجعة نفسه).

## 2) الجدول الموحد — البند ← المرجع ← الدرس ← الإجراء

| البند | المرجع المفتوح المصدر | الدرس المستخلص | الإجراء في هذه الجولة |
|---|---|---|---|
| مفاتيح المجموعات والتدوير | MLS RFC 9420 · Sender-Keys (Signal) | كل تغيّر عضوية يرفع الإصدار (epoch/commit) — المُزال/المغادر لا يقرأ ما بعده | **منفذ**: علم `key_rotation_pending` خادمي + تدوير مضمون عند الفتح |
| هوية المرسل على الطريق | Signal «Sealed Sender» | المستقبل يتحقق من هوية المرسل المستمدة من الخادم، لا من ادعاء الحمولة | محقق سابقًا (senderId مُصادَق + AAD `snd:`) — مطابقة موثقة بلا تغيير |
| إخفاء الميتاداتا | Signal Sealed Sender | الشهادة تُغلف مع الرسالة ولا يرى الخادم طرفية العلاقة | نمطنا أصرم (giftwrap بلا مرسل ظاهر) — بلا تغيير |
| ملفات الخادم المشفرة | AWS Encryption SDK · GCP KMS | السياق (اسم/غرض الملف) يُربط بالبصمة عبر AAD فلا إعادة وسام | **منفذ**: صيغة `enc3` تربط اسم الملف بـAAD |
| الخزنة المحلية | Threema (PIN بلا استرجاع) · Signal Screen Lock | تهيئة متصاعدة لمحاولات الفشل، ولا مسار استرجاع سحابي | محقق سابقًا (BACKOFF_MS + قفل مؤقت) — مطابقة موثقة |
| تشفير قاعدة الجهاز | Signal (SQLCipher + Keystore) | مفتاح القاعدة غير قابل للاستخراج من تخزين النظام | مطابق بنمطنا (مفتاح جهاز غير قابل للاستخراج في الخزنة الافتراضية) |
| البث وضوابط السبام | WhatsApp Broadcast (256/قائمة) · OWASP API4 | حد أعضاء + تهدئة + احترام إيقاف المستلم | حدودنا أصرم (50/قائمة، 20/دقيقة، تهدئة 30 د) — مطابقة موثقة |
| البحث العربي | Lucene ArabicNormalizer | إسقاط التشكيل والتطويل، توحيد الهمزات والة والى | مطابق حرفيًا في ن9 — مطابقة موثقة بلا تغيير |
| توثيق المفتاح | Signal Safety Number + QR | مسح QR هو التحقق الأمثل، والتغيّر يستدعي إعادة توثيق | مطابق في ن10 (TOFU مربوط بالمفتاح يسقط تلقائيًا) |
| مفاتيح المكالمات | ZRTP (Multistream) | كل جلسة وسط ملح مستقل — لا تكرار IV عبر المكالمات | محقق سابقًا (nonce الطرفين في ملح HKDF) — مطابقة موثقة |
| ثبات الاختبارات | fast-check (بذور حتمية) | البذور الموثقة تجعل الخصائص قابلة لإعادة العرض في CI | محقق سابقًا (بذور CI المضادة حتمية) — مطابقة موثقة |
| تحديد المعدل الخادمي | OWASP API4 | غياب تحديد المعدل ثغرة مستقلة | مطابق (auth/api/upload limiters) — والنقطة الجديدة `/versions` داخل apiLimiter |
| الكتالوج والطلبات (ن1، ن2) | WhatsApp Business (كتالوج/حالة) | أدوات التجارة داخل المحادثة لا خارجها | منفذ في الجولات السابقة — الخادم أعمى حتى فيها |

## 3) الزبدة المنفذة في هذه الجولة — بتحكم إيجابي

### أ) التدوير المضمون عند تغيّر العضوية (درس MLS RFC 9420 / Sender-Keys)

**ما وجدته المصادر**: في Sender-Keys (بروتوكول مجموعات Signal) «حين يغادر أحد، يولّد الجميع مفاتيح مرسل جديدة ويعيد توزيعها، فلا يقرأ المغادر شيئًا بعده» (Haven؛ Trail of Bits؛ تحليل arXiv 2301.07045 نفسه يصف أن الإزالة تُلزم حذف كل المفاتيح والبدء من جديد). وفي MLS (RFC 9420) كل تغيّر عضوية Commit ينتج epoch جديدًا، والعضو الجديد لا يرى ما قبله ولا المغادر ما بعده.

**ما كان عندنا**: التدوير الحي موجود لكنه **بأفضل جهد** — لا يقع إلا إذا كان مشرف متصل ومركز على المحادثة نفسها لحظة الإزالة (`member:removed` في app.js). لو كان الجميع متقطعين لحظة التغيّر بقي الإصدار القديم صالحًا للمُزال بلا سقف زمني.

**العلاج المنفذ** (الخادم أعمى حرفيًا — لا يلف مفتاحًا):
- `db.js`: عمود `key_rotation_pending` على المحادثات + جملة `setKeyRotationPending`.
- `server.js`: مقبس الإزالة (`DELETE /members/:userId`) والمغادرة (`POST /leave`) يرفعان العلم؛ `GET /key-state` يكشفه؛ وأول `POST /group-key/bulk` ناجح يمحوه.
- `app.js`: وحدة تدوير واحدة `rotateGroupKey()` تستعملها الثلاثة (التحكم اليدوي، التدوير الحي، وعند الفتح) — وعند فتح المحادثة يقرأ المشرف العلم فتدوير إن كان مرفوعًا، حتى لو جاء كل المتصلون متأخرين أيامًا.

**التحكم الإيجابي** (`tests/research-oss.test.js`): قبل أي تغيّر العلم ساكن؛ الإزالة ترفعه والإصدار ثابت (الخادم لا يلف)؛ أول تدوير يمحيه ويرفع الإصدار؛ والمغادرة الطوعية ترفعه أيضًا.

### ب) ربط اسم الملف المشفر بسياقه — enc3 (درس AWS Encryption SDK / GCP KMS)

**ما وجدته المصادر**: AWS Encryption SDK يلزم كل عملية تمرير AAD سياقًا (BodyAAD) — السياق جزء من حساب البصمة فلا يمكن إعادة استخدام نص مشفر تحت غرض آخر؛ وGCP KMS يوثق AAD كأداة ربط السياق.

**ما كان عندنا**: صيغة `enc2:<iv>:<ct>:<tag>` بلا AAD إطلاقًا — نسخ ملف مشفر تحت اسم آخر (أو تبديل بايتات ملفين) يفك بنجاح تحت الاسم الجديد: «إعادة وسام» ممكنة تشفيريًا.

**العلاج المنفذ**:
- `db-encryption.js`: `encryptBuffer(key, buf, name?)` يكتب `enc3:<nameB64>:<iv>:<ct>:<tag>` بـAAD = `yijeeb-file:<name>`؛ `decryptBuffer` يشتق AAD من **اسم المستدعي** (سجل قاعدة البيانات الموثوق) حصرًا لا من الترويسة القابلة للتحرير، ويرفض enc3 بلا سياق، ويرفض ترويسة مخالفة بصراحة قبل لمس التشفير. enc2 القديم يبقى مقروءًا (توافق خلفي) ولا يُكتب جديدًا.
- `store.js` + `tools.js`: مواقع الكتابة والقراءة الأربعة (مستندات الوكلاء وصادراتهم) تمرر اسم الملف الفعلي.

**التحكم الإيجابي**: دورة كاملة بالاسم الصحيح؛ إعادة الوسام باسم آخر تُرفض (`/إعادة وسام/`)؛ ترويسة محرّرة تُرفض؛ خلط محتوى ملفين تحت اسم واحد يكسر البصمة؛ enc2 يبقى مقروءًا.

## 4) المطابقات الموثقة — ما قرأناه فوجدناه محققًا (بلا تغيير عمدًا)

- **البحث العربي (ن9)**: تطبيع vsearch (إسقاط التشكيل والتطويل، أإآ→ا، ة→ه، ى→ي، ؤ→و، ئ→ي) يطابق Lucene ArabicNormalizer — مرجع البحث العربي المفتوح بنيويًا.
- **الخزنة (ن9-الأمن + applock)**: تهيئة متصاعدة بعدّاد فشل وطابع سماح لاحق — نمط Threema في حماية PIN، وبلا أي استرجاع سحابي (Threema: «لا استرجاع لأسباب أمنية، الحل إعادة تهيئة»).
- **المدة الافتراضية للخزنة على الجهاز**: مفتاح غير قابل للاستخراج (`non-extractable`) + فتح صامت — نمط Signal (SQLCipher بمفتاح Keystore غير قابل للتصدير).
- **البث (ن11)**: حدودنا (50 عضوًا/قائمة و5 قوائم و20 رسالة/دقيقة وتهدئة 30 دقيقة وإيقاف مستلم محفوظ محليًا) أصرم من واتساب بيزنس نفسه (256/قائمة بلا تهدئة على مستوى التطبيق)، ومطابقة لروح OWASP API4.
- **مفاتيح المكالمات**: ملح HKDF يحوي nonce الطرفين لكل مكالمة — نمط ZRTP Multistream في اشتقاق مفاتيح مستقلة لكل جلسة من تبادل واحد.
- **ثبات CI**: البذور الحتمية الموثقة لمثال CI المضاد — الممارسة الرسمية لـfast-check («الخصائص تصير حتمية كليًا ببذرة ثابتة»).
- **الترتيب**: `ORDER BY id DESC` حصرًا يقطع الشك في الطوابع المضببة — نفس مبدأ ترتيب MLS المضاد للتباس الـepoch (أول Commit صالح يفوز).

## 5) ما لم يُنفذ في هذه الجولة — ولماذا (أهداف غير مباشرة موثقة للمراحل اللاحقة)

1. **TreeKEM/MLS كاملًا**: تعقيد شجرة المفاتيح لا يبرَر لحجم مجموعاتنا الحالي (سقف عملي صغير) — Sender-Keys + التدوير المضمون يعطيان الخصائص نفسها بالمقياس الحالي. المرحلة اللاحقة: تقييم OpenMLS عند تجاوز سقف الأعضاء.
2. **Sealed Sender بمعنى Signal الكامل** (دلالات تسليم + شهادات مرسل موقعة): يتطلب بنية شهادات وتوكنات تسليم جديدة خادمية؛ نمطنا الحالي (giftwrap + senderId مُصادَق من الجلسة) يعطي خصوصية العلاقة والتحقق من الانهماك ببنية أبسط. موثق كامتداد مستقبلي.
3. **تدوير زمني دوري للمجموعات** (MLS يوصي بتحديثات كل ساعات إلى أيام): يتطلب جدولة على العملاء وحالة اتصال؛ التدوير عند تغيّر العضوية هو الحالة الأخطر وقد أُغلق الآن. موثق كتحسين لاحق خفيف.
4. **تشفير المرفقات على القرص الخادمي بسياق مسارها**: المرفقات تُخزن بايتاتها المشفرة E2EE أصلًا (الخادم لا يفكها) — لا سياق يربطه لأن الفك لا يقع على الخادم إطلاقًا. غير منطبق بنيةً.

## 6) المصادر (كلها فُتحت وقرئت في هذه الجولة)

- Signal — Sealed Sender: https://signal.org/blog/sealed-sender
- Signal — Double Ratchet Specification: https://signal.org/docs/specifications/doubleratchet
- Sender Keys analysis (Balbás et al., 2023): https://arxiv.org/pdf/2301.07045
- Sender-Keys rotation on membership change (شرح مبسط مطابق للبروتوكول): https://havenmessenger.com/blog/posts/sender-keys-group-messaging-explained
- Trail of Bits — Better Encrypted Group Chat: https://blog.trailofbits.com/2019/08/06/better-encrypted-group-chat
- RFC 9420 — The Messaging Layer Security (MLS) Protocol: https://datatracker.ietf.org/doc/html/rfc9420
- RFC 9750 — MLS Architecture (دور خدمة التسليم وترتيب الـCommits): https://architecture.messaginglayersecurity.rocks · https://www.rfc-editor.org/info/rfc9750
- Matrix — Megolm group ratchet: https://spec.matrix.org/v1.19/olm-megolm/megolm
- ZRTP (draft-zimmermann-avt-zrtp-22 — Multistream mode): https://datatracker.ietf.org/doc/html/draft-zimmermann-avt-zrtp-22
- Signal — Screen Lock: https://support.signal.org/hc/en-us/articles/360007059572-Screen-Lock
- Threema — التشفير المحلي وPIN: https://threema.com/en/faq/crypto-local · استرجاع العبارة: https://threema.com/en/faq/lost-pass
- Signal على أندرويد — SQLCipher وKeystore: https://security.stackexchange.com/questions/277330/how-does-signal-protect-data-on-the-device-from-unauthorized-access · https://discuss.zetetic.net/t/what-is-the-recommended-way-to-handle-the-encryption-key-for-the-database-on-android/1343
- AWS Encryption SDK — Body AAD Reference: https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/body-aad-reference.html
- Google Cloud KMS — Additional authenticated data: https://docs.cloud.google.com/kms/docs/additional-authenticated-data
- fast-check — لماذا اختبار الخصائص والبذور الحتمية: https://fast-check.dev/docs/introduction/why-property-based · https://www.npmjs.com/package/@fast-check/vitest
- Signal — Safety Number وQR: https://support.signal.org/hc/en-us/articles/360007060632-What-is-a-safety-number-and-why-do-I-see-that-it-changed
- WhatsApp — قوائم البث (256 متصلًا): https://faq.whatsapp.com/861663048350950
- Lucene ArabicNormalizer (التطبيع العربي المرجعي): https://lucene.apache.org/core/4_4_0/analyzers-common/org/apache/lucene/analysis/ar/ArabicNormalizer.html
- OWASP API Security — API4 Lack of Resources & Rate Limiting: https://api-security.owasp.org/editions/2019/en/0xa4-lack-of-resources-and-rate-limiting
