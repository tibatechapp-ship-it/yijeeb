// Yijeeb Media E2EE — التقنية 4: طبقة تشفير إضافية على إطارات المكالمات
// (فكرة Insertable Streams كما في Jitsi — وأصلها ZRTP في baresip-studio)
//
// WebRTC ينقل الوسائط عبر DTLS-SRTP طرف-لطرف أصلًا؛ هذه الطبقة تشفّر كل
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

  /** درس المراجعة 2026-12-16 (مفاتيح وسائط لكل مكالمة): سر ECDH بمفاتيح ثابتة
   * يتكرر عبر المكالمات — وبادئة IV العشوائية 32-بت + عداد يبدأ من صفر تعني
   * احتمال تكرار IV فعلي عبر المكالمات في GCM. العلاج بنمط ZRTP: nonce من الطرفين
   * (32 بايت لكل طرف تعبر الإشارات معتمة) يدخل ملح HKDF — مفاتيح لكل مكالمة
   * حتى مع السر نفسه. بلا nonces → السلوك القديم حرفيًا (توافق كامل).
   * درس المراجعة 2026-12-19 (fail-closed): nonce حاضر لكنه غير صالح له لا مرسل
   * مشروعًا — العميل الجديد يرسل hex-64 دائمًا (newMediaNonce)، والعميل القديم
   * لا يرسل شيئًا؛ فالقيمة المشوهة = عبث أو خلل ⇒ رمي، لا تعامل كغياب (كان
   * يخفض الملح صامتًا إلى فارغ = مفاتيح v1 ثابتة عبر المكالمات).
   * الغياب (undefined) وحده هو التوافق القديم المشروع. */
  function nonceBytes(n) {
    if (typeof n !== "string" || !/^[0-9a-fA-F]{64}$/.test(n)) return null;
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) out[i] = parseInt(n.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  /** التمييز بين «حاضر غير صالح» (رمي) و«غائب» (توافق قديم) */
  function noncePresence(n) {
    if (n === undefined || n === null || n === "") return "absent";
    return nonceBytes(n) ? "valid" : "invalid";
  }

  async function deriveKeys(rawSharedB64, opts = {}) {
    if (!rawSharedB64) throw new Error("السر المشترك مطلوب لمفاتيح الوسائط");
    const pA = noncePresence(opts.callerNonce);
    const pB = noncePresence(opts.calleeNonce);
    if (pA === "invalid" || pB === "invalid") {
      throw new Error("nonce الوسائط حاضر لكنه غير صالح — رفض الخفض الصامت إلى مفاتيح v1");
    }
    const nA = nonceBytes(opts.callerNonce);
    const nB = nonceBytes(opts.calleeNonce);
    // الملح: nonce المتصل ثم nonce المستقبل بترتيب قياسي متفق عليه — الطرفان يحسبان
    // نفس الملح مهما كان دورهما؛ الغياب معًا (عميل قديم) = ملح فارغ = مفاتيح v1 نفسها
    const salt = nA && nB ? new Uint8Array(64) : new Uint8Array(0);
    if (nA && nB) { salt.set(nA, 0); salt.set(nB, 32); }
    const base = await crypto.subtle.importKey("raw", unb64(rawSharedB64), "HKDF", false, ["deriveKey"]);
    const mk = (info) => crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: enc.encode(info) },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
    );
    const keys = { a2b: await mk("yijeeb-media-v1/caller-to-callee"), b2a: await mk("yijeeb-media-v1/callee-to-caller") };
    // مفتاح لكل مكالمة؟ علم معلن — لا يخفي الطبقة خفضها المحتمل عن مستدعيها
    keys.perCallKeys = !!(nA && nB);
    return keys;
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

  /** مثيل تشفير/فك لإطار واحد حسب الدور — keys قد تكون وعدًا (مفاتيح لكل مكالمة
   * تُحسم عند وصول nonce الطرف؛ الإطارات لا تجري قبل اكتمال تفاوض ICE أصلًا) */
  function createMediaE2EE({ role, keys }) {
    if (role !== "caller" && role !== "callee") throw new Error("الدور غير معروف (caller|callee)");
    let sendKey = null;
    let recvKey = null;
    async function ensureKeys() {
      if (sendKey) return;
      const k = keys instanceof Promise ? await keys : keys;
      if (!k || !k.a2b || !k.b2a) throw new Error("مفاتيح الوسائط غير جاهزة");
      sendKey = role === "caller" ? k.a2b : k.b2a;
      recvKey = role === "caller" ? k.b2a : k.a2b;
    }
    // مفاتيح متزامنة (الاختبارات والمسار القديم) تُثبت فورًا كالسابق — بلا microtask
    if (!(keys instanceof Promise)) {
      if (!keys || !keys.a2b || !keys.b2a) throw new Error("مفاتيح الوسائط غير جاهزة");
      sendKey = role === "caller" ? keys.a2b : keys.b2a;
      recvKey = role === "caller" ? keys.b2a : keys.a2b;
    }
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
      await ensureKeys();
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
      await ensureKeys();
      const iv = buf.slice(0, 12);
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, recvKey, buf.slice(12));
      return { ...chunk, data: pt };
    }

    return { role, encryptFrame, decryptFrame, get sendKey() { return sendKey; }, get recvKey() { return recvKey; } };
  }

  /** هل يدعم المتصفف حقن المحولات — بالمسار الذي يربطه attach فعلًا؟
   * درس المراجعة 2026-12-17: كان يعيد true على RTCRtpScriptTransform أيضًا بينما
   * attach يربك createEncodedStreams حصرًا — فتظهر شارة E2EE بلا إطار واحد مشفر.
   * الصدق المعلن: الشارة تعلن ما يعمل فعلًا لا ما قد يعمل نظريًا. */
  function supported(pc) {
    try {
      const eps = [...(pc && pc.getSenders ? pc.getSenders() : []), ...(pc && pc.getReceivers ? pc.getReceivers() : [])];
      return eps.some((ep) => ep && typeof ep.createEncodedStreams === "function");
    } catch { return false; }
  }

  /** ربط التشفير بكل المسارات — الإطار الفاشل يُسقط لا يُنهي التدفق.
   * يعيد عدد النقاط المربوطة فعلًا (0 = المتصفح لا يدعم المسار → الطبقة معطلة).
   * درس المراجعة 2026-12-17: كان TransformStream واحدًا مشتركًا بين كل النقاط —
   * مكالمة صوت+فيديو (مساران) تقفل كتابة المجري الثاني (WritableStream is locked)
   * فيُلغى الربط كله. الآن مجري مستقل لكل نقطة، ونقطة فاشلة لا تُسقط البقية. */
  function attach(pc, e2ee) {
    let wired = 0;
    const mkSend = () => new TransformStream({
      transform: async (chunk, ctl) => {
        try { ctl.enqueue(await e2ee.encryptFrame(chunk)); } catch { /* إسقاط */ }
      },
    });
    const mkRecv = () => new TransformStream({
      transform: async (chunk, ctl) => {
        try { ctl.enqueue(await e2ee.decryptFrame(chunk)); } catch { /* إسقاط إطار تالف */ }
      },
    });
    const wire = (endpoints, mk) => {
      for (const ep of endpoints) {
        if (typeof ep.createEncodedStreams !== "function") continue;
        try {
          const { readable, writable } = ep.createEncodedStreams();
          // v4-د9م: pipeTo بلا معالجة = unhandled rejection عند إغلاق/إبطال المجرى
          readable.pipeThrough(mk()).pipeTo(writable).catch(() => {});
          wired++;
        } catch { /* نقطة واحدة فاشلة لا تُسقط البقية */ }
      }
    };
    wire(pc.getSenders(), mkSend);
    wire(pc.getReceivers(), mkRecv);
    return wired;
  }

  return { deriveKeys, createMediaE2EE, supported, attach, deriveSAS };
})();

if (typeof window !== "undefined") window.YijMedia = YijMedia;
if (typeof module !== "undefined" && module.exports) module.exports = YijMedia;
