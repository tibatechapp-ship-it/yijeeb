// Yijeeb Media E2EE — التقنية 4: طبقة تشفير إضافية على إطارات المكالمات
// (فكرة Insertable Streams كما في Jitsi — وأصلها ZRTP في baresip-studio)
//
// WebRTC ينقل الوسائط عبر DTLS-SRTP طرف-لططف أصلًا؛ هذه الطبقة تشفّر كل
// إطار مرمّز قبل إرساله (AES-256-GCM) بمفتاح مشتق من سر ECDH بين الطرفين،
// فلا يستطيع أي وسيط (SFU/وكيل/مشغّل شبكة) فك الإطارات حتى مع DTLS
// — دفاع عميق بالطريقة نفسها التي يضيف بها Jitsi E2EE فوق SFU.
//
// فصل الأدوار: مفتاح الإرسال من المتصل إلى المستقبل (a2b) مستقل عن العكسي
// (b2a) عبر HKDF info مختلف — يمنع تصادم IV بين الاتجاهين.
// صيغة الإطار المشفر: [12-بايت IV][ciphertext+tag] — فك فاشل = إسقاط الإطار.
// يعمل في المتصفح (window.YijMedia) وفي Node (module.exports) للاختبارات.
const YijMedia = (() => {
  const enc = new TextEncoder();
  const unb64 = (s) =>
    (typeof atob === "function" ? Uint8Array.from(atob(s), (c) => c.charCodeAt(0)) : Uint8Array.from(Buffer.from(s, "base64")));

  /** مشتق مفتاحي الاتجاهين من سر ECDH الخام — حتمي للطرفين */
  async function deriveKeys(rawSharedB64) {
    if (!rawSharedB64) throw new Error("السر المشترك مطلوب لمفاتيح الوسائط");
    const base = await crypto.subtle.importKey("raw", unb64(rawSharedB64), "HKDF", false, ["deriveKey"]);
    const mk = (info) => crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode(info) },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
    );
    return { a2b: await mk("yijeeb-media-v1/caller-to-callee"), b2a: await mk("yijeeb-media-v1/callee-to-caller") };
  }

  /** ت21: رمز التحقق القصير (SAS بنمط ZRTP في baresip) — يُشتق محليًا من سر ECDH
   * نفسه ويُعرض على الطرفين للمقارنة البصرية أثناء المكالمة، ولا يُرسل أبدًا.
   * الرمز: 6 أرقام بتحيّز صفري (BigInt فوق ناتج HKDF كامل ثم mod 10^6).
   * البصمة: SHA-256 فوق ناتج HKDF نفسه — تعبر قناة الإشارات للتحقق الآلي،
   * ولا يمكن عكسها للرمز (32 بايت مقابل 10^6) ولا للسر الخام. */
  async function deriveSAS(rawSharedB64) {
    if (!rawSharedB64) throw new Error("السر المشترك مطلوب لاشتقاق SAS");
    const base = await crypto.subtle.importKey("raw", unb64(rawSharedB64), "HKDF", false, ["deriveBits"]);
    const bits = new Uint8Array(await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode("yijeeb-media-v1/sas") },
      base, 256
    ));
    let n = 0n;
    for (const b of bits) n = (n << 8n) | BigInt(b);
    const code = String(Number(n % 1000000n)).padStart(6, "0");
    const fpBuf = await crypto.subtle.digest("SHA-256", bits);
    const fp = [...new Uint8Array(fpBuf)].map((x) => x.toString(16).padStart(2, "0")).join("");
    return { code, fp };
  }

  /** مثيل تشفير/فك لإطار واحد حسب الدور */
  function createMediaE2EE({ role, keys }) {
    if (role !== "caller" && role !== "callee") throw new Error("الدور غير معروف (caller|callee)");
    const sendKey = role === "caller" ? keys.a2b : keys.b2a;
    const recvKey = role === "caller" ? keys.b2a : keys.a2b;
    const prefix = crypto.getRandomValues(new Uint8Array(4));
    let counter = 0;

    function nextIv() {
      counter += 1;
      const iv = new Uint8Array(12);
      iv.set(prefix, 0);
      const dv = new DataView(iv.buffer);
      dv.setUint32(4, Math.floor(counter / 0x100000000)); // 8 بايت عداد BE (دقيق حتى 2^53)
      dv.setUint32(8, counter >>> 0);
      return iv;
    }

    async function encryptFrame(chunk) {
      if (!chunk || !(chunk.data instanceof ArrayBuffer || chunk.data instanceof Uint8Array)) {
        throw new Error("إطار غير صالح");
      }
      const data = chunk.data instanceof Uint8Array ? chunk.data : new Uint8Array(chunk.data);
      const iv = nextIv();
      const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, sendKey, data);
      const out = new Uint8Array(12 + ct.byteLength);
      out.set(iv, 0);
      out.set(new Uint8Array(ct), 12);
      return { ...chunk, data: out.buffer };
    }

    async function decryptFrame(chunk) {
      const buf = chunk.data instanceof Uint8Array ? chunk.data : new Uint8Array(chunk.data);
      if (buf.length < 13) throw new Error("إطار مشفر قصير جدًا");
      const iv = buf.slice(0, 12);
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, recvKey, buf.slice(12));
      return { ...chunk, data: pt };
    }

    return { role, encryptFrame, decryptFrame, sendKey, recvKey };
  }

  /** هل يدعم المتصفح حقن المحولات؟ (legacy insertable streams أو ScriptTransform) */
  function supported(pc) {
    try {
      const s = pc && pc.getSenders()[0];
      if (s && typeof s.createEncodedStreams === "function") return true;
      return typeof (typeof window !== "undefined" && window.RTCRtpScriptTransform) === "function";
    } catch { return false; }
  }

  /** ربط التشفير بكل المسارات — الإطار الفاشل يُسقط لا يُنهي التدفق */
  function attach(pc, e2ee) {
    const wire = (endpoints, transform) => {
      for (const ep of endpoints) {
        if (typeof ep.createEncodedStreams !== "function") continue;
        const { readable, writable } = ep.createEncodedStreams();
        readable.pipeThrough(transform).pipeTo(writable);
      }
    };
    wire(pc.getSenders(), new TransformStream({
      transform: async (chunk, ctl) => {
        try { ctl.enqueue(await e2ee.encryptFrame(chunk)); } catch { /* إسقاط */ }
      },
    }));
    wire(pc.getReceivers(), new TransformStream({
      transform: async (chunk, ctl) => {
        try { ctl.enqueue(await e2ee.decryptFrame(chunk)); } catch { /* إسقاط إطار تالف */ }
      },
    }));
  }

  return { deriveKeys, createMediaE2EE, supported, attach, deriveSAS };
})();

if (typeof window !== "undefined") window.YijMedia = YijMedia;
if (typeof module !== "undefined" && module.exports) module.exports = YijMedia;
