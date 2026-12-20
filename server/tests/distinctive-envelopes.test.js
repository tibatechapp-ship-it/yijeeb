"use strict";
/* ============================================================
   W4-م2/م3 — عقد الوحدات التمييزية: بطاقات العروض المشفرة {k:"offer"}
   والملصقات العربية الهندسية {k:"sticker"} (~220 بايت تُرسم محليًا).
   يثبت دستور الوحدتين: https حصرًا، بلا String() عشوائي، hasOwn حصرًا
   (فخاخ النموذج الأولي تُرفض)، والجسر إلى YijMerchant.orderEnv متوافق
   حرفيًا ({ sid, s, n }) بلا أي نوع خادمي جديد.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert/strict");
const Offer = require("../../app/offer-card.js");
const Sticker = require("../../app/sticker-env.js");
const Merchant = require("../../app/merchant.js");

test("offerEnv يرفض الروابط غير الآمنة وفخاخ النموذج الأولي", () => {
  assert.equal(Offer.sanitizeHttpsUrl("javascript:alert(1)"), null);
  assert.equal(Offer.sanitizeHttpsUrl("http://insecure.example/x"), null);
  assert.equal(Offer.sanitizeHttpsUrl("data:text/html,x"), null);
  assert.equal(Offer.sanitizeHttpsUrl("https://ok.example/x?y=1"), "https://ok.example/x?y=1");
  // غير نصي يمر عبر cleanText الصارم — بلا String() عشوائي
  assert.equal(Offer.offerEnv({ oid: "o1", title: { toString: null }, priceAfter: 10 }), null);
  // خصائص وراثية فقط (بلا ملكية) — hasOwn يرفضها
  assert.equal(Offer.isOfferEnv({ k: "offer", o: Object.create({ oid: "fake", t: "x", pa: 1, pb: 1 }) }), null);
  // حمولة سليمة تُدقق وتُعاد بنفس القيم
  const env = Offer.offerEnv({ oid: "o2", title: "عرض سليم", priceAfter: 99, priceBefore: 150 });
  assert.ok(Offer.isOfferEnv(env), "دائرة التدقق سليمة");
});

test("share_target يستخرج عرض إنستغرام ويحوّله بنظافة إلى طلب YijMerchant", () => {
  const parsed = Offer.parseShareTarget("?title=عود+شتوي&text=خصم+اليوم+https://www.instagram.com/p/ABC123/");
  assert.equal(parsed.platform, "instagram");
  const env = Offer.offerEnv({
    oid: "off-1",
    title: parsed.title,
    url: parsed.url,
    priceBefore: 400,
    priceAfter: 299,
    handle: "@@diriyah_oud",
  });
  assert.equal(env.o.h, "@diriyah_oud", "المقبض يتطهر من @ المزدوجة");
  assert.equal(env.o.pf, "instagram");
  const order = Offer.toOrderEnv(env, "ORD-42", "مع تغليف هدية");
  assert.deepEqual(order.k, "order");
  assert.equal(order.o.s, "received");
  // التوافق الحرفي مع عقد merchant.orderEnv — نفس الحقول والدلالة
  const merchantEnv = Merchant.orderEnv(order.o.sid, order.o.s, order.o.n);
  assert.deepEqual(merchantEnv.o, { sid: "ORD-42", s: "received", n: order.o.n });
});

test("stickerEnv يبقى مصغّرًا ويغلق خصوصية التنزيل بشدة", () => {
  const stk = Sticker.stickerEnv({ text: "أبشر بعزّك", sub: "ترحيب", frame: "najd", pal: "__proto__" });
  assert.equal(stk.s.p, "emerald-gold", "__proto__ لا يمر كوحة ألوان (hasOwn)");
  assert.ok(JSON.stringify(stk).length < 180, "الوصفة الهندسية أصغر من رسالة نصية");
  assert.equal(Sticker.canDownloadStory({ allowDownload: true }), true);
  assert.equal(Sticker.canDownloadStory({ allowDownload: false }), false);
  assert.equal(Sticker.canDownloadStory({}), false);
  assert.equal(Sticker.canDownloadStory(null), false);
  // فخ prototype: وسم وارد بخصائص وراثية يُرفض
  assert.equal(Sticker.isStickerEnv({ k: "sticker", s: Object.create({ t: "مزيف" }) }), null);
  // الرسم خارج المتصفح (بلا canvas) يفشل سليمًا بلا استثناء
  assert.equal(Sticker.renderToCanvas(null, stk), false);
  assert.equal(Sticker.renderToCanvas({}, stk), false);
});
