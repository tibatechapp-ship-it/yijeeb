package app.yijeeb.twa;

import android.os.Build;
import android.os.Bundle;
import android.view.WindowManager;
import com.google.androidbrowserhelper.trusted.LauncherActivity;

/**
 * W5-ج (مراجعة 2026-12-21 — بند FLAG_SECURE): غلاف الإقلاع الآمن.
 *
 * يمنع لقطات الشاشة ومعاينة «المهام الأخيرة» لنافذة الغلاف داخل TWA.
 * حد التغطية الموثق بصدق (ADR-013 فئة 3): نافذة محتوى TWA نفسها يملكها
 * المتصفح (Chrome) فلا ينتقل FLAG_SECURE إليها من الغلاف — التغطية
 * الكاملة للمحتوى تتطلب وضع WebView أصلي داخل التطبيق (قرار معماري
 * موثق في سجل العيوب وخارطة الطريق). سلوك المتصفحات غير Chromium
 * NOT_VERIFIED — لم تُختبر على أجهزة حقيقية في هذه الجولة.
 *
 * ملاحظة النشر: سكربت build-android.sh ينقل هذا الصنف إلى مسار الحزمة
 * الفعلية ويعدّل إعلان الحزمة عند استخدام ANDROID_PACKAGE_NAME مخصص —
 * Java يتطلب مسارًا مطابقًا لإعلان الحزمة وإلا انهار الإقلاع بـClassNotFoundException.
 */
public class SecureLauncherActivity extends LauncherActivity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        // منع التقاط نافذة الغلاف (لقطات الشاشة + معاينة المهام الأخيرة تظهر سوداء)
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        if (Build.VERSION.SDK_INT >= 31) {
            // API 31+: إلغاء لقطة المعاينة في شريط المهام الأخيرة حصرًا لهذا النشاط
            setRecentsScreenshotEnabled(false);
        }
        super.onCreate(savedInstanceState);
    }
}
