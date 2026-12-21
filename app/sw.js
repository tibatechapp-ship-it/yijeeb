const CACHE = "yijeeb-v30"; // W5.1 (W6-02): tofu.js وidentity-store.js في التخزين المسبق — أول تشغيل أوفلاين يفقد حارس TOFU ومخزن الهوية كان ثغرة موثوقية R-04؛ ai-assist يبقى خارج القائمة (تحميل كسول عند فتح اللوحة — قرار W5-03) ففشله أوفلاين تدهور تجربة مقبول موثق
// أصول التطبيق تُسبق التخزين عند التثبيت — TYB-7: كانت القائمة ناقصة 8 ملفات (identity،
// media-e2ee، fanout، webxdc، vault، applock، local-rules، words-ar) وتطبيقات webxdc
// نفسها، فكان أول تحميل أوفلاين يفشل. الطلبات ذات ?v= تُخزَّن بمفتاحها الكامل.
// G-1: google.js محلي، وسكربت GIS من accounts.google.com يمر مباشرة (بلا تخزين) —
// لا يُحفظ إطلاقًا لأنه خارج الأصل وطلب الشبكة للـAPI فقط يُوجَّه هنا.
const ASSETS = [
  "/", "/index.html", "/style.css", "/app.js", "/prekeys.js", "/i18n.js", "/crypto.js", "/ratchet.js",
  "/vendor/qrcode.js", "/vendor/ml-kem.js", "/zatca.js", "/xdc-sign.js", "/assistant.js", "/agents.js", "/local-rules.js", "/words-ar.js", // M3.3 حزمة ML-KEM + M4.1/M4.3 فاتورة الزاتكا وسجل التطبيقات الموقّع
  "/identity.js", "/media-e2ee.js", "/fanout.js", "/webxdc.js", "/vault.js", "/applock.js",
  "/google.js", "/merchant.js", "/catalog.js", // G-1 + N1/N2/N3/N4: وحدات وضع التاجر النقية
  "/listfilters.js", "/reactions.js", "/vsearch.js", // الجولة الثالثة: ن6/ن7/ن8/ن9 — وحدات نقية محلية
  "/conv-labels.js", "/broadcast.js", "/insights.js", // الجولة الرابعة: ن5/ن11/ن12 — وحدات نقية محلية
  "/asr-local.js", "/accessibility.html", // المرحلة 1: M1.3 وحدة التفريغ المحلي النقية + M1.5 صفحة إفصاح الوصول
  "/fonts/fonts.css", "/fonts/cairo-arabic.woff2", "/fonts/cairo-latin.woff2", "/fonts/cairo-latin--ext.woff2", "/fonts/inter-latin.woff2", "/fonts/inter-latin--ext.woff2", // مراجعة 2026-12: الخطوط محلية — أوفلاين كامل بلا طرف ثالث
  "/manifest.json", "/icons/icon-192.png", "/icons/icon-512.png",
  "/xdc-registry.json", // v4-د1: تحقق التوقيع وقت التشغيل يحتاج السجل أوفلاين أيضًا
  "/tab-lock.js", "/offer-card.js", "/sticker-env.js", "/chat-basics.js", // W4+W5-ب: الوحدات التمييزية المربوطة بالرندر — كلها {k} محلية
  "/tofu.js", "/identity-store.js", // W5.1 (W6-02/R-04): حارس TOFU ومخزن الهوية أساسيان لأول تشغيل أوفلاين — كانا يُجلبان ديناميكيًا فقط فيفشل الإقلاع بلا شبكة
  "/ai-assist-loader.js", // W5.1 (W6-05): محمّل الوحدة الثقيلة للوحة المساعد (وحدة ai-assist نفسها تبقى كسولة خارج القائمة)
  "/webxdc/xdc-bridge.js", "/webxdc/poll/index.html", "/webxdc/poll/app.js",
  "/webxdc/list/index.html", "/webxdc/list/app.js",
];

self.addEventListener("install", (e) => e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting())));
self.addEventListener("activate", (e) => e.waitUntil(
  self.clients.claim().then(() =>
    caches.keys().then((ks) => Promise.all(
      // مراجعة 2026-12-21: تُمسح ذاكرات أصول الإصدارات القديمة حصرًا (yijeeb-v<رقم>)
      // — كان النمط السابق k !== CACHE يمسح ذاكرة نموذج ASR (yijeeb-asr-v1) عند كل
      // ترقية، فيعاد تنزيله صمتًا، مع أن عقد asr-clear في هذا الملف نفسه ينص:
      // «الحزمة لا تُمسح عند ترقية كاش الأصول — المسح بموافقة المستخدم حصرًا»
      ks.filter((k) => /^yijeeb-v\d+/.test(k) && k !== CACHE).map((k) => caches.delete(k))
    ))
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

// ===== M1.3 — نقل نموذج التفريغ المحلي داخل Service Worker (ADR-003) =====
// بيئة تشغيل ن8 هي الـSW نفسه: كاش مخصص منفصل عن كاش الأصول (yijeeb-asr-v1) حتى
// لا تُمس نسخة الأصول ولا تُمسح عند ترقية التطبيق، والحزمة كسولة بعد موافقة صريحة
// وبلا شبكة بعد أول تنزيل. السكربتات المضمنة هنا تنقل البايتات حصرًا — لا محتوى
// رسائل ولا مفاتيح تمر من هذا المسار أبدًا.
const ASR_CACHE = "yijeeb-asr-v1";
const ASR_FILE_CAP = 100 * 1024 * 1024; // سقف الملف الواحد — لا فيضان ذاكرة بالغلط

function asrReply(e, id, payload, transfer) {
  // الرد على المنفذ المُحوَّل أولًا (MessageChannel من الصفحة) — وe.source احتياطًا
  const port = e.ports && e.ports[0];
  const src = port || e.source || (e.data && e.data.port);
  if (src && typeof src.postMessage === "function") src.postMessage({ id, ...payload }, transfer || []);
}

self.addEventListener("message", (e) => {
  // YJ-15 (CodeQL missing-origin-check): أي رسالة من خارج أصل التطبيق تُرفض —
  // عامل الخدمة خدمة خاصة بالتطبيق، لا مفتوحة لأي سياق آخر
  if (e.origin && e.origin !== self.location.origin) return;
  const d = e.data || {};
  if (!d || typeof d.t !== "string" || typeof d.id === "undefined") return;
  if (d.t === "asr-fetch") {
    // جلب كسول كاش-أولًا: أول تنزيل يخزّن في الكاش المخصص، وما بعده يعمل بلا شبكة
    e.waitUntil((async () => {
      try {
        const url = typeof d.url === "string" && (d.url.startsWith("https://") || d.url.startsWith("http://")) ? d.url : null;
        if (!url) throw new Error("bad-url");
        // YJ-15 (CodeQL client-side-request-forgery): الجلب مقصور على أصل التطبيق
        // نفسه — نموذج ASR ذاتي الاستضافة (ADR-003)، ولا يتحول عامل الخدمة
        // إلى بروكسي جلب لأي نطاق آخر
        if (new URL(url).origin !== self.location.origin) throw new Error("origin-not-allowed");
        const c = await caches.open(ASR_CACHE);
        let res = await c.match(url);
        let cached = !!res;
        if (!res) {
          res = await fetch(url, { mode: "cors", credentials: "omit" });
          if (!res.ok) throw new Error("HTTP " + res.status);
          if (res.body) {
            const len = Number(res.headers.get("content-length") || 0);
            if (len > ASR_FILE_CAP) throw new Error("too-big");
          }
          await c.put(url, res.clone());
        }
        const buf = await res.arrayBuffer();
        if (buf.byteLength > ASR_FILE_CAP) throw new Error("too-big");
        asrReply(e, d.id, { ok: true, cached, bytes: buf.byteLength, buf }, [buf]); // نقل بلا نسخ
      } catch (err) {
        asrReply(e, d.id, { ok: false, error: String((err && err.message) || err) });
      }
    })());
  } else if (d.t === "asr-clear") {
    // مسح صريح بموافقة المستخدم — الحزمة لا تُمسح عند ترقية كاش الأصول
    e.waitUntil((async () => {
      try {
        const ok = await caches.delete(ASR_CACHE);
        asrReply(e, d.id, { ok, cleared: true });
      } catch (err) {
        asrReply(e, d.id, { ok: false, error: String((err && err.message) || err) });
      }
    })());
  } else if (d.t === "asr-stats") {
    // جرد الحزمة المخزنة — عدّاد صادق للتنزيل الأول وحجمه
    e.waitUntil((async () => {
      try {
        const c = await caches.open(ASR_CACHE);
        const keys = await c.keys();
        const items = [];
        for (const k of keys) {
          const r = await c.match(k);
          const b = r ? (await r.arrayBuffer()).byteLength : 0;
          items.push({ url: k.url, bytes: b });
        }
        asrReply(e, d.id, { ok: true, items, totalBytes: items.reduce((s, i) => s + i.bytes, 0) });
      } catch (err) {
        asrReply(e, d.id, { ok: false, error: String((err && err.message) || err) });
      }
    })());
  }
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