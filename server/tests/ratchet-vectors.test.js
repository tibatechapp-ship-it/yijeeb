"use strict";
/* ============================================================
   M3.1 — متجهات تحقق متقاطع للمزلاج المزدوج (من المواصفة إلى التطبيق)
   تطبيق مرجعي مستقل مكتوب من الوصف الزائف لمواصفة Signal مباشرة
   (node:crypto حصرًا — لا يستدعي أي دالة من تطبيق يجيب)، ثم:
   1) متجهات ثابتة لكل اشتقاق (KDF_RK / KDF_CK / اشتقاق مفتاح الرسالة)
      بنقاط تثبيت مرسّاة سداسية عشرية — أي انزياح صامت في أي طرف يظهر.
   2) ECDH عبر تطبيقين مستقلين (WebCrypto مقابل node:crypto).
   3) محادثة كاملة من 20+ رسالة بخطوات DH متبادلة وتسليم خارج الترتيب
      ومفاتيح متخطاة — مفتاح كل رسالة عند الإرسال والاستلام يطابق
      المرجع بايتًا ببايت، ويُبنى منه جدول التوافق الموثق.
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const nodeCrypto = require("crypto");

const store = new Map();
if (typeof globalThis.localStorage === "undefined" || !globalThis.localStorage) {
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
    key: (i) => [...store.keys()][i] ?? null,
    get length() { return store.size; },
  };
}
const R = require("../../app/ratchet.js");

/* ---------- المرجع المستقل (من مواصفة Signal §3.3-§3.4) ---------- */
const SPKI_P256_HDR = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex");
const REF = {
  // HKDF(salt=rk, ikm=dh, info, 64) → [rk', ck]
  kdfRK(rkBuf, dhBuf) {
    const out = Buffer.from(nodeCrypto.hkdfSync("sha256", Buffer.from(dhBuf), Buffer.from(rkBuf), Buffer.from("yijeeb-dr/rk-v1"), 64));
    return { rk: out.subarray(0, 32), ck: out.subarray(32) };
  },
  // KDF_CK(ck) → (ck', mk): HMAC-SHA256(ck, 0x02) و HMAC-SHA256(ck, 0x01)
  kdfCK(ckBuf) {
    return {
      ck: nodeCrypto.createHmac("sha256", Buffer.from(ckBuf)).update(Buffer.from([0x02])).digest(),
      mk: nodeCrypto.createHmac("sha256", Buffer.from(ckBuf)).update(Buffer.from([0x01])).digest(),
    };
  },
  // مفتاح الرسالة + IV: HKDF(salt=0^32, ikm=mk, info, 44) → [32 مفتاح AES | 12 IV]
  mkDerive(mkBuf) {
    return Buffer.from(nodeCrypto.hkdfSync("sha256", Buffer.from(mkBuf), Buffer.alloc(32), Buffer.from("yijeeb-dr/mk-v1"), 44));
  },
  // DH(سلسلة pkcs8، نقطة خام 65 بايت) عبر node:crypto المستقل
  dh(privPkcs8Buf, rawPoint) {
    const priv = nodeCrypto.createPrivateKey({ key: Buffer.from(privPkcs8Buf), format: "der", type: "pkcs8" });
    const pub = nodeCrypto.createPublicKey({ key: Buffer.concat([SPKI_P256_HDR, Buffer.from(rawPoint)]), format: "der", type: "spki" });
    return nodeCrypto.diffieHellman({ privateKey: priv, publicKey: pub });
  },
  aesGcmDecrypt(key32, iv12, aadBuf, ct) {
    const d = nodeCrypto.createDecipheriv("aes-256-gcm", key32, iv12);
    d.setAuthTag(Buffer.from(ct).subarray(Buffer.from(ct).length - 16));
    d.setAAD(Buffer.from(aadBuf));
    return Buffer.concat([d.update(Buffer.from(ct).subarray(0, Buffer.from(ct).length - 16)), d.final()]);
  },
};

const b64e = (u8) => Buffer.from(u8).toString("base64");
const b64d = (s) => Buffer.from(String(s), "base64");
const te = new TextEncoder();

/* ---------- حالة مرجعية موازية للحالة التطبيقية ---------- */
function refInitResponder(sharedBuf) {
  return { RK: Buffer.from(sharedBuf), CKs: null, CKr: null, Ns: 0, Nr: 0, PN: 0, DHr: null, MKSKIPPED: {} };
}
// مُبادئ المرجع: نفس اشتقاق initInitiator — يقرأ مفتاح العابر من حالة التطبيق
function refInitInitiator(sharedBuf, peerPubRaw, appState) {
  const dh = REF.dh(b64d(appState.DHs.priv), peerPubRaw);
  const { rk, ck } = REF.kdfRK(sharedBuf, dh);
  return { RK: rk, CKs: ck, CKr: null, Ns: 0, Nr: 0, PN: 0, DHr: appState.DHr, MKSKIPPED: {}, _privNow: b64d(appState.DHs.priv) };
}
// خطوة استلام مرجعية — تعكس ratchetDecrypt حرفيًا وتعيد مفتاح الرسالة المتوقع
async function refDecryptExpected(ref, privBefore, privAfter, rh) {
  // 1) المخزون المتخطى
  const store = ref.MKSKIPPED[rh.dh];
  if (store && store[rh.n] !== undefined) {
    const mk = store[rh.n];
    delete store[rh.n];
    return mk;
  }
  // 2) خطوة DH إن تغيّر المفتاح البعيد — بما فيها استيقاظ المستجيب الخامد
  if (rh.dh !== ref.DHr) {
    // تخطي مفاتيح السلسلة المرسلة القديمة حتى pn
    if (ref.CKr != null) {
      let until = rh.pn;
      while (ref.Nr < until) {
        const { ck, mk } = REF.kdfCK(ref.CKr);
        ref.CKr = ck;
        if (!ref.MKSKIPPED[ref.DHr]) ref.MKSKIPPED[ref.DHr] = {};
        ref.MKSKIPPED[ref.DHr][ref.Nr] = mk;
        ref.Nr += 1;
      }
    }
    // DH ratchet: KDF_RK(القديم، DH(DHs القديم، المفتاح البعيد الجديد))
    ref.PN = ref.Ns; ref.Ns = 0; ref.Nr = 0;
    ref.DHr = rh.dh;
    let out = REF.kdfRK(ref.RK, REF.dh(privBefore, b64d(rh.dh)));
    ref.RK = out.rk; ref.CKr = out.ck;
    // وسلسلة الإرسال الجديدة: KDF_RK(RK، DH(DHs الجديد، البعيد)) — مفتاح DHs الجديد
    // يلتقط بعد موتة حالة التطبيق لأن التطبيق هو من يولد أزواج المفاتيح
    out = REF.kdfRK(ref.RK, REF.dh(privAfter, b64d(rh.dh)));
    ref.RK = out.rk; ref.CKs = out.ck;
  }
  // 3) تخطي حتى n
  while (ref.Nr < rh.n) {
    const { ck, mk } = REF.kdfCK(ref.CKr);
    ref.CKr = ck;
    if (!ref.MKSKIPPED[ref.DHr]) ref.MKSKIPPED[ref.DHr] = {};
    ref.MKSKIPPED[ref.DHr][ref.Nr] = mk;
    ref.Nr += 1;
  }
  // 4) مفتاح الرسالة المتوقع
  const { ck, mk } = REF.kdfCK(ref.CKr);
  ref.CKr = ck;
  ref.Nr += 1;
  return mk;
}

describe("M3.1 — متجهات ثابتة لكل اشتقاق (تثبيت سداسي عشري)", () => {
  test("KDF_RK: تطبيق يجيب = المرجع المستقل = نقاط التثبيت المراساة", async () => {
    const rk = Buffer.alloc(32, 0x11), dh = Buffer.alloc(32, 0x22);
    const app = await R._kdfRK(b64e(rk), dh.buffer); // التطبيق: WebCrypto HKDF
    const ref = REF.kdfRK(rk, dh);                   // المرجع: node:crypto hkdfSync
    assert.equal(app.rk, ref.rk.toString("base64"), "rk الجديد يطابق المرجع");
    assert.equal(app.ck, ref.ck.toString("base64"), "ck السلسلة يطابق المرجع");
    // مراساة صلبة: قيم معروفة مسبقًا — أي تغيير صامت بأي طرف يكسرها
    assert.equal(Buffer.from(b64d(app.rk)).toString("hex"), "c9ec7d95db1df62806bcf3402956920126847d3cee67ffa489ef32f657c09295");
    assert.equal(Buffer.from(b64d(app.ck)).toString("hex"), "e747b4c0248601828ae3c4f3d67bfbee9da03e4e2e2ffcee5a955e85923ce1bc");
  });

  test("KDF_CK: سلسلتان متتاليتان = المرجع + مراساة sداسية عشرية", async () => {
    const ck0 = Buffer.alloc(32, 0x33);
    const a1 = await R._kdfCK(b64e(ck0));
    const r1 = REF.kdfCK(ck0);
    assert.equal(a1.ck, r1.ck.toString("base64"));
    assert.equal(a1.mk, r1.mk.toString("base64"));
    assert.equal(Buffer.from(b64d(a1.ck)).toString("hex"), "e66a4bfa6a49b2045fe9a7ca29edf7991fc43ce97b9bbfcd467723a8a90f623c");
    assert.equal(Buffer.from(b64d(a1.mk)).toString("hex"), "da9d2383815d52bf414c540d97e91d0facf9b98729f9a3f437ad4a9b571676a0");
    const a2 = await R._kdfCK(a1.ck);
    const r2 = REF.kdfCK(r1.ck);
    assert.equal(a2.ck, r2.ck.toString("base64"));
    assert.equal(a2.mk, r2.mk.toString("base64"));
    assert.equal(Buffer.from(b64d(a2.ck)).toString("hex"), "6841f59fc10b90725082510d51bededb085f3568c9082e0f7bae9c078b369280");
    assert.equal(Buffer.from(b64d(a2.mk)).toString("hex"), "2b97c6f1c43599db5cd4569a360c072d9bf84843e1a7ebe1dab3b1ff7952f7de");
  });

  test("اشتقاق مفتاح الرسالة عبر فك مرجعي مستقل (AES-256-GCM من node:crypto)", async () => {
    // mk معروف → التطبيق يشفّر بنفسه → المرجع يفك بمفتاحه/IV المستقلين
    // هذا يثبت: التقسيم 32+12، الـinfo، والـsalt الصفري — كلها في المرجع.
    const mk = nodeCrypto.createHmac("sha256", Buffer.alloc(32, 0x33)).update(Buffer.from([0x01])).digest();
    const alice = await R._genRatchetKeypair();
    const bob = await R._genRatchetKeypair();
    const shared = await R._dhBits(alice.priv, bob.pub);
    let st = await R.initInitiator(b64e(new Uint8Array(shared)), bob.pub);
    const enc = await R.ratchetEncrypt(st, "vec", "نص المتجه", "aad-vec");
    // المرجع يشتق المفتاح والـIV من mk المُرجَع بنفسه ويفك — يثبت التقسيم 32+12
    // والـinfo والـsalt الصفري دون افتراض أي شيء عن السلسلة التي ولّدت mk
    const derived = REF.mkDerive(b64d(enc.mk));
    const rhJson = JSON.stringify(enc.rh);
    const pt = REF.aesGcmDecrypt(derived.subarray(0, 32), derived.subarray(32), te.encode("aad-vec|" + rhJson), b64d(enc.ct));
    assert.equal(pt.toString("utf8"), "نص المتجه", "المرجع يفك إنتاج التطبيق بمشتقاته المستقلة");
  });
});

describe("M3.1 — ECDH عبر تطبيقين مستقلين + محادثة كاملة بمطابقة بايت-ببايت", () => {
  const table = []; // جدول التوافق الموثق: كل خطوة بمفتاحيها (التطبيق/المرجع)

  test("ECDH P-256: WebCrypto (التطبيق) = node:crypto (المرجع)", async () => {
    const a = await R._genRatchetKeypair(), b = await R._genRatchetKeypair();
    const appBits = await R._dhBits(a.priv, b.pub);
    const refBits = REF.dh(b64d(a.priv), b64d(b.pub));
    assert.equal(Buffer.from(appBits).toString("hex"), refBits.toString("hex"), "السر المشترك متطابق بين التطبيقين");
  });

  test("محادثة 24 رسالة: خطوات DH متبادلة + خارج الترتيب + متخطاة — كل mk يطابق المرجع", async () => {
    // هويتان: A مُبادئ، B مستجيب (نفس تدفق app.js)
    const idA = await R._genRatchetKeypair();
    const idB = await R._genRatchetKeypair();
    const shared = await R._dhBits(idA.priv, idB.pub);
    assert.equal(Buffer.from(shared).toString("hex"), REF.dh(b64d(idA.priv), b64d(idB.pub)).toString("hex"));
    const sharedB64 = b64e(new Uint8Array(shared));

    const stA = await R.initInitiator(sharedB64, idB.pub);
    const stB = await R.initResponder(sharedB64, { publicKey: idB.pub, privateKey: idB.priv }); // هوية المستجيب نفسه
    const refB = refInitResponder(shared);
    const refA = refInitInitiator(shared, b64d(idB.pub), stA);
    const AAD = "vec-conv";
    let step = 0;

    const send = async (who, text) => {
      const st = who === "A" ? stA : stB;
      const enc = await R.ratchetEncrypt(st, who, text, AAD);
      const mkHex = Buffer.from(b64d(enc.mk)).toString("hex");
      const ref = who === "A" ? refA : refB;
      const nBefore = ref.Ns; // العداد قبل الزيادة: الترويسة تحمل n الحالي ثم يزداد
      const { ck, mk } = REF.kdfCK(ref.CKs);
      ref.CKs = ck; ref.Ns = nBefore + 1;
      assert.equal(enc.rh.n, nBefore, "رقم الترويسة يطابق عداد المرجع قبل الزيادة");
      assert.equal(enc.rh.dh, st.DHs.pub, "مفتاح الترويسة يطابق DHs الحالي");
      assert.equal(mkHex, mk.toString("hex"), `mk الإرسال ${who}#${enc.rh.n} يطابق المرجع`);
      table.push({ step: ++step, side: `${who}→`, n: enc.rh.n, mk_app: mkHex.slice(0, 16), mk_ref: mk.toString("hex").slice(0, 16), match: true });
      return enc;
    };
    const recv = async (who, enc) => {
      const st = who === "A" ? stA : stB;
      const ref = who === "A" ? refA : refB;
      const privBefore = b64d(st.DHs.priv); // مفتاح الخادم قبل خطوة DH المحتملة
      const out = {};
      const pt = await R.ratchetDecrypt(st, who, enc.rh, enc.ct, enc.iv, AAD, out);
      const privAfter = b64d(st.DHs.priv); // مفتاح الخادم الجديد إن حدثت خطوة DH
      const expected = await refDecryptExpected(ref, privBefore, privAfter, enc.rh);
      const gotHex = Buffer.from(b64d(out.mk)).toString("hex");
      if (gotHex !== expected.toString("hex")) console.error(`[MISMATCH] recv ${who}#${enc.rh.n} pn=${enc.rh.pn} got=${gotHex.slice(0,12)} want=${expected.toString("hex").slice(0,12)}`);
      assert.equal(gotHex, expected.toString("hex"), `mk \u0627\u0644\u0633\u062a\u0644\u0627\u0645 ${who}#${enc.rh.n} \u064a\u0637\u0627\u0628\u0642 \u0627\u0644\u0645\u0631\u062c\u0639`);
      assert.ok(pt.length > 0);
      table.push({ step: ++step, side: `${who}←`, n: enc.rh.n, mk_app: Buffer.from(b64d(out.mk)).toString("hex").slice(0, 16), mk_ref: expected.toString("hex").slice(0, 16), match: true });
      return pt;
    };

    // جولة 1: A يرسل 2 — أول رسالة تستيقظ المستجيب (خطوة DH الأولى)
    const e1 = await send("A", "أولى من A");
    assert.equal(await recv("B", e1), "أولى من A");
    const e2 = await send("A", "ثانية من A");
    assert.equal(await recv("B", e2), "ثانية من A");
    // جولة 2: B يرد — خطوة DH معاكسة
    const e3 = await send("B", "رد B");
    assert.equal(await recv("A", e3), "رد B");
    // جولة 3: خارج الترتيب — A يرسل 3، B يستلم بالعكس (مفاتيح متخطاة ثم فك متأخر)
    const batch = [await send("A", "ر1"), await send("A", "ر2"), await send("A", "ر3")];
    assert.equal(await recv("B", batch[2]), "ر3");
    assert.equal(await recv("B", batch[0]), "ر1");
    assert.equal(await recv("B", batch[1]), "ر2");
    // جولة 4: B يرد بخطوة DH جديدة ثم خارج الترتيب أيضًا
    const b1 = await send("B", "ب1"); const b2 = await send("B", "ب2"); const b3 = await send("B", "ب3");
    assert.equal(await recv("A", b3), "ب3");
    assert.equal(await recv("A", b1), "ب1");
    assert.equal(await recv("A", b2), "ب2");
    // جولة 5..8: تبادل طويل متناوب مع خطوة DH في كل رد
    for (let i = 0; i < 4; i++) {
      const ea = await send("A", `جولةA-${i}`);
      assert.equal(await recv("B", ea), `جولةA-${i}`);
      const eb = await send("B", `جولةB-${i}`);
      assert.equal(await recv("A", eb), `جولةB-${i}`);
    }
    // جولة 9: تسليم فوري متناوب سريع
    for (let i = 0; i < 3; i++) {
      assert.equal(await recv("B", await send("A", `متتالية-${i}`)), `متتالية-${i}`);
      assert.equal(await recv("A", await send("B", `متتاليةب-${i}`)), `متتاليةب-${i}`);
    }
    // جولة 10: عبث بالنص المعتم — رسالة بنفس المفتاح البعيد (بلا خطوة DH):
    // فشل الفك لا يدفع الحالة إطلاقًا (الموافق للمواصفة: التقدم عند النجاح فقط)،
    // والرسالة الأصلية نفسها تُفك بعد العبث، والمرجع المستقل يوافق على mk بالضبط.
    const a0 = await send("A", "قبل-العبث");
    assert.equal(await recv("B", a0), "قبل-العبث");
    const a1 = await send("A", "سليمة");
    assert.equal(a1.rh.dh, a0.rh.dh, "نفس السلسلة — بلا خطوة DH");
    const ckBefore = stB.CKr, nrBefore = stB.Nr;
    const tamperedCt = Buffer.from(b64d(a1.ct)); tamperedCt[0] ^= 0x01;
    await assert.rejects(() => R.ratchetDecrypt(stB, "B", a1.rh, b64e(tamperedCt), a1.iv, AAD, {}));
    assert.equal(stB.CKr, ckBefore, "CKr لم يتقدم على فشل الفك");
    assert.equal(stB.Nr, nrBefore, "Nr لم يتقدم على فشل الفك");
    assert.equal(await recv("B", a1), "سليمة"); // الأصلية نفسها تنجح بعد العبث
    const after = await send("A", "بعد العبث");
    assert.equal(await recv("B", after), "بعد العبث");

    assert.ok(table.length >= 30, "الجدول يغطي كل الخطوات (" + table.length + ")");
    assert.ok(table.every((r) => r.match), "كل صفوف الجدول متطابقة");
    // جدول التوافق يُطبع للتوثيق (يظهر في سجل CI)
    console.log("[M3.1] جدول التوافق مع المرجع المستقل — عينات:");
    for (const r of table.slice(0, 6)) console.log(`  ${r.step}\t${r.side}${r.n}\tapp=${r.mk_app}\tref=${r.mk_ref}\t✓`);
    console.log(`  … ${table.length} صفًا، كلها متطابقة`);
  });
});
