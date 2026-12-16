# الانضمام إلى F-Droid — خطوات الرفع الفعلية (M2.2)

البيانات الكاملة جاهزة في [`app.yijeeb.twa.yml`](app.yijeeb.twa.yml). ما تبقى
**خطوات خارجية** يملكها صاحب الحساب فقط (لا تُنفذ داخل بيئة التطوير):

1. **Fork مستودع fdroiddata** وإضافة ملف البيانات باسم `metadata/app.yijeeb.twa.yml` كما هو.
2. **استبدال `AllowedAPKSigningKeys`** ببصمة شهادة التوقيع الفعلية:
   ```bash
   keytool -list -v -keystore yijeeb-android.keystore -alias yijeeb | grep "SHA256"
   ```
3. **التحقق من البناء داخل fdroidserver**:
   ```bash
   docker run -v "$PWD:/mnt" registry.gitlab.com/fdroid/fdroid-server:latest build app.yijeeb.twa
   ```
   البناء يمر تلقائيًا لأن التطبيق بنية متحققة (M1.2: مطابقة تجزئات بنيتين مستقلتين
   عبر `scripts/verify-reproducible.sh`).
4. **طلب الدمج** إلى fdroiddata عبر GitLab، مع رابط التحقق المتكرر.
5. بعد الدمج تُبنى الحزمة ويظهر صف التطبيق العربي؛ الطلب الثاني إضافة لسجل التطبيق.

## معيار القبول (ن8)
صف تطبيق منشور ببناء متحقق — لا يُعلن إلا بعد الدمج الفعلي وصفحة متجر ظاهرة.
