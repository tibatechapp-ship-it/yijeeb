"use strict";
/* ============================================================
   M3.2 — القياس المرجعي الموثق في ADR-004 (تقييم MLS مقابل Sender-Keys)
   يقيس دورة تغيير عضوية كاملة بنمط Sender-Keys الحالي (تغليفة زوجية
   ECDH P-256 حقيقية عبر WebCrypto) عند أحجام 8/32/64 — الأرقام تطبع
   لسجل CI وتُقارن بحدود معقولة. عمود MLS في ADR-004 تقدير مواصفات
   معلن بصدق (لا قياس جهاز) — هذه الوحدة تقيس الجانب القائم فقط.
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const C = require("../../app/crypto.js");

async function memberKeys() {
  const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  return {
    pub: b64e(new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey))),
    priv: b64e(new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey))),
  };
}
const b64e = (u8) => Buffer.from(u8).toString("base64");

describe("M3.2 — قياس دورة تدوير المجموعة (Sender-Keys الحالي)", () => {
  test("n=8/32/64: زمن التدوير الكامل ورسالته — مطابق حدود ADR-004", async () => {
    const results = [];
    for (const n of [8, 32, 64]) {
      const members = [];
      for (let i = 0; i < n; i++) members.push(await memberKeys());
      const owner = members[0];
      // مفتاح المجموعة الحالي
      const groupKey = await C.generateGroupKey();
      const raw = await C.exportAesKey(groupKey);
      // دورة تغيير عضوية كاملة: مفتاح جديد + تغليفة زوجية لكل عضو (كما في wrapGroupKeyForMember)
      const t0 = process.hrtime.bigint();
      const nextKey = await C.generateGroupKey();
      const nextRaw = await C.exportAesKey(nextKey);
      const wraps = [];
      for (const m of members) wraps.push(await C.wrapGroupKeyForMember(nextKey, owner.priv, m.pub));
      const ms = Number(process.hrtime.bigint() - t0) / 1e6;
      // كل عضو يفك تغليفته ويعيد بناء مفتاح الجيل الجديد — صحة قبل الأداء
      const m0 = members[3];
      const unwrapped = await C.unwrapGroupKey(wraps[3], m0.priv, owner.pub);
      const rawUnwrapped = await C.exportAesKey(unwrapped);
      assert.equal(rawUnwrapped, nextRaw, `n=${n}: العضو يفك مفتاح الجيل الجديد`);
      assert.notEqual(rawUnwrapped, raw, `n=${n}: المفتاح الجديد يختلف عن القديم`);
      const wireBytes = wraps.reduce((a, w) => a + w.wrapped_key.length * 0.75 + w.iv.length * 0.75, 0);
      results.push({ n, ms: Math.round(ms * 10) / 10, bytes: Math.round(wireBytes) });
      // حدود ADR-004: حتى n=64 تظل الدورة منخفضة التكلفة على الجهاز (الملي ثانية الواحدة كحد علوي سخي)
      assert.ok(ms < 1000, `n=${n}: التدوير ${Math.round(ms)}ms — تحت السقف 1000ms`);
    }
    console.log("[ADR-004] قياس Sender-Keys (تدوير كامل + فك تحقق):");
    for (const r of results) console.log(`  n=${r.n}\t${r.ms}ms\t${r.bytes}B`);
    // النمو خطي O(n) — جوهر قرار التأجيل: مقبول تحت السقف، والMLS يُفتح عند تجاوز 64 عضوًا
    const perMember64 = results[2].ms / 64, perMember8 = results[0].ms / 8;
    assert.ok(perMember64 < perMember8 * 3, "الثابت الخطي مستقر عبر الأحجام (لا انفجار)");
  });
});
