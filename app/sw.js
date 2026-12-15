const CACHE = "yijeeb-v18"; // الجولة الرابعة: ن5 تسميات محلية مشفرة + ن11 بث تجميعي بضوابط سبام + ن12 بطاقة أداء سبعة أيام
// أصول التطبيق تُسبق التخزين عند التثبيت — TYB-7: كانت القائمة ناقصة 8 ملفات (identity،
// media-e2ee، fanout، webxdc، vault، applock، local-rules، words-ar) وتطبيقات webxdc
// نفسها، فكان أول تحميل أوفلاين يفشل. الطلبات ذات ?v= تُخزَّن بمفتاحها الكامل.
// G-1: google.js محلي، وسكربت GIS من accounts.google.com يمر مباشرة (بلا تخزين) —
// لا يُحفظ إطلاقًا لأنه خارج الأصل وطلب الشبكة للـAPI فقط يُوجَّه هنا.
const ASSETS = [
  "/", "/index.html", "/style.css", "/app.js", "/i18n.js", "/crypto.js", "/ratchet.js",
  "/vendor/qrcode.js", "/assistant.js", "/agents.js", "/local-rules.js", "/words-ar.js",
  "/identity.js", "/media-e2ee.js", "/fanout.js", "/webxdc.js", "/vault.js", "/applock.js",
  "/google.js", "/merchant.js", "/catalog.js", // G-1 + N1/N2/N3/N4: وحدات وضع التاجر النقية
  "/listfilters.js", "/reactions.js", "/vsearch.js", // الجولة الثالثة: ن6/ن7/ن8/ن9 — وحدات نقية محلية
  "/conv-labels.js", "/broadcast.js", "/insights.js", // الجولة الرابعة: ن5/ن11/ن12 — وحدات نقية محلية
  "/manifest.json", "/icons/icon-192.png", "/icons/icon-512.png",
  "/webxdc/xdc-bridge.js", "/webxdc/poll/index.html", "/webxdc/poll/app.js",
  "/webxdc/list/index.html", "/webxdc/list/app.js",
];

self.addEventListener("install", (e) => e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting())));
self.addEventListener("activate", (e) => e.waitUntil(
  self.clients.claim().then(() =>
    caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
  )
));

self.addEventListener("fetch", (e) => {
  if (e.request.method !== "GET") return;
  // طلبات الشبكة للـ API والـ socket تمر مباشرة
  if (e.request.url.includes("/api/") || e.request.url.includes("/socket.io")) return;
  // TYB-7: Stale-While-Revalidate بمفتاح كامل يشمل ?v= — كان Cache-First مع
  // ignoreSearch يخدم النسخة القديمة للأبد مهما رُفع رقم الإصدار (الإبطال بـ?v= معطَّل).
  // الآن: الرابط الجديد (?v=N) لا يطابق مفاتيح النسخ القديمة فيجلب طازجًا أولًا،
  // والزيارة التالية لنفس الرابط تُخدم فورًا مع تحديث خلفي، وأوفلاين يُجرَّب المسمّى
  // فقط كملجأ أخير ثم صفحة التنقل.
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const cached = await cache.match(e.request); // مطابقة تامة — بلا تجاهل لسلسلة الاستعلام
    const refresh = fetch(e.request).then((res) => {
      if (res && res.ok) cache.put(e.request, res.clone());
      return res;
    }).catch(() => null);
    if (cached) return cached; // SWR: عرض فوري والتحديث خلفي جارٍ
    const net = await refresh;
    if (net) return net;
    // أوفلاين: آخر ملجأ — مطابقة بالمسمّى فقط ثم صفحة التنقل
    const stale = await cache.match(e.request, { ignoreSearch: true });
    if (stale) return stale;
    if (e.request.mode === "navigate") return caches.match("/index.html");
    return Response.error();
  })());
});

// ===== Web Push =====
self.addEventListener("push", (e) => {
  let data = { title: "يجيب", body: "رسالة جديدة", url: "/" };
  try { data = { ...data, ...e.data.json() }; } catch {}
  const tag = (data.data && typeof data.data.tk === "string" && data.data.tk)
    ? data.data.tk.slice(0, 64) : "yijeeb"; // رمز التوجيه = هوية المحادثة محليًا — تجميع بلا كش ميتاداتا خارج الجهاز
  e.waitUntil(self.registration.showNotification(data.title, {
    body: data.body,
    icon: "/icons/icon-192.png",
    badge: "/icons/icon-192.png",
    // جولة 2026-12 (R3-ث8): tag يجمع إشعارات المحادثة الواحدة بدل تكديسها،
    // وlang/dir للعربية — كان النص العربي يُعرض بترتيب خاطئ على بعض المنصات
    tag,
    lang: "ar",
    dir: "rtl",
    data: { url: data.url },
    vibrate: [80, 40, 80],
  }));
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const url = e.notification.data?.url || "/";
  // تحصين H4: مسار نسبي على الأصل نفسه حصرًا — حمولة الدفع (مهما كان مصدرها)
  // لا تفتح أبدًا عنوانًا خارجيًا عبر openWindow؛ أي شيء آخر يعود إلى "/"
  const safe = typeof url === "string" && url.startsWith("/") && !url.startsWith("//") ? url : "/";
  e.waitUntil(clients.matchAll({ type: "window", includeUncontrolled: true }).then((list) => {
    for (const c of list) { if ("focus" in c) return c.focus(); }
    return clients.openWindow(safe);
  }));
});
