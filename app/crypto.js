// Yijeeb E2EE — ECDH P-256 + HKDF + AES-GCM (Web Crypto فقط)
// تصدير مزدوج: window في المتصفح، module.exports في Node (للاختبارات)
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijCrypto = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  // إصلاح قنبلة المكدس: تقسيم البايتات بدل spread — مخازن كبيرة (مرفقات مستقبلًا) لا تفشل
  const b64 = (buf) => {
    const u = new Uint8Array(buf);
    let s = "";
    for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000));
    return btoa(s);
  };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

  async function genKeypair() {
    const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"]);
    const pub = await crypto.subtle.exportKey("raw", kp.publicKey);
    const priv = await crypto.subtle.exportKey("pkcs8", kp.privateKey);
    return { publicKey: b64(pub), privateKey: b64(priv) };
  }

  const importPriv = (k) => crypto.subtle.importKey("pkcs8", unb64(k), { name: "ECDH", namedCurve: "P-256" }, false, ["deriveKey", "deriveBits"]);
  const importPub = (k) => crypto.subtle.importKey("raw", unb64(k), { name: "ECDH", namedCurve: "P-256" }, false, []);

  async function deriveShared(myPrivB64, theirPubB64) {
    const shared = await crypto.subtle.deriveBits(
      { name: "ECDH", public: await importPub(theirPubB64) },
      await importPriv(myPrivB64),
      256
    );
    const base = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode("yijeeb-v1") },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
    );
  }

  // WS-3.4: بتّات ECDH الخام (قبل HKDF) — بذرة الجلسة للـDouble Ratchet.
  // الطرفان يحصلان على القيمة نفسها حتميًا، ولا تُرسل عبر الشبكة أبدًا.
  async function deriveSharedBits(myPrivB64, theirPubB64) {
    const shared = await crypto.subtle.deriveBits(
      { name: "ECDH", public: await importPub(theirPubB64) },
      await importPriv(myPrivB64),
      256
    );
    return b64(shared);
  }

  // WS-X: AAD اختياري — يربط النص المعتم بمحادثته/مرسله/إصدار المفتاح/نوعه
  // (يمنع على الخادم إعادة إرسال رسالة أو نقلها بين سياقات). بلا aad = السلوك القديم
  // للتوافق مع الرسائل الموجودة مسبقًا.
  async function encrypt(key, plaintext, aad) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const opts = aad ? { name: "AES-GCM", iv, additionalData: enc.encode(String(aad)) } : { name: "AES-GCM", iv };
    const ct = await crypto.subtle.encrypt(opts, key, enc.encode(plaintext));
    return { ciphertext: b64(ct), iv: b64(iv) };
  }
  async function decrypt(key, ctB64, ivB64, aad) {
    const opts = aad ? { name: "AES-GCM", iv: unb64(ivB64), additionalData: enc.encode(String(aad)) } : { name: "AES-GCM", iv: unb64(ivB64) };
    const pt = await crypto.subtle.decrypt(opts, key, unb64(ctB64));
    return dec.decode(pt);
  }

  async function generateGroupKey() {
    return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  }
  async function exportAesKey(key) { return b64(await crypto.subtle.exportKey("raw", key)); }
  async function importAesKey(rawB64) { return crypto.subtle.importKey("raw", unb64(rawB64), { name: "AES-GCM" }, true, ["encrypt", "decrypt"]); }

  // W3 (CR-010 + مراجعة Gemini): غلاف مفاتيح المجموعات مربوط بسياقه —
  // (convId, keyVersion, ownerPub, memberPub) تدخل AAD، والبادئة gk2: داخل
  // wrapped_key نفسه تميز الصيغة الجديدة. الخادم (أو أي وسيط) لا يستطيع
  // نقل غلاف عضو بين محادثتين/إصدارين/عضوين دون كسر بصمة AES-GCM.
  // الأغلفة القديمة بلا بادئة تبقى مقروءة (توافق خلفي كامل).
  const GK_V2_PREFIX = "gk2:";
  function groupKeyAAD(convId, keyVersion, ownerPubB64, memberPubB64) {
    return enc.encode(
      "yijeeb-gk-v2|" + String(convId) + "|" + String(keyVersion) + "|" + String(ownerPubB64) + "|" + String(memberPubB64)
    );
  }
  async function wrapGroupKeyForMember(groupAesKey, ownerPrivB64, memberPubB64, aadBytes) {
    const shared = await deriveShared(ownerPrivB64, memberPubB64);
    const raw = await crypto.subtle.exportKey("raw", groupAesKey);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const hasAad = aadBytes instanceof Uint8Array && aadBytes.byteLength > 0;
    const opts = hasAad
      ? { name: "AES-GCM", iv, additionalData: aadBytes }
      : { name: "AES-GCM", iv };
    const ct = await crypto.subtle.encrypt(opts, shared, raw);
    // gk2: يحمل السياق داخل الحمولة نفسها — نزع البادئة عند فكها يتطلب السياق المطابق
    return { wrapped_key: (hasAad ? GK_V2_PREFIX : "") + b64(ct), iv: b64(iv) };
  }
  async function unwrapGroupKey(payload, memberPrivB64, ownerPubB64, aadBytes) {
    if (!payload || typeof payload.wrapped_key !== "string" || typeof payload.iv !== "string") {
      throw new Error("bad group key wrap");
    }
    const isV2 = payload.wrapped_key.startsWith(GK_V2_PREFIX);
    // gk2 بلا سياق المستدعي يُرفض — غلاف مربوط بسياق لا يُفك بلا سياقه
    if (isV2 && !(aadBytes instanceof Uint8Array && aadBytes.byteLength > 0)) {
      throw new Error("gk2 wrap requires AAD context");
    }
    const ctB64 = isV2 ? payload.wrapped_key.slice(GK_V2_PREFIX.length) : payload.wrapped_key;
    const shared = await deriveShared(memberPrivB64, ownerPubB64);
    const opts = isV2
      ? { name: "AES-GCM", iv: unb64(payload.iv), additionalData: aadBytes }
      : { name: "AES-GCM", iv: unb64(payload.iv) };
    const raw = await crypto.subtle.decrypt(opts, shared, unb64(ctB64));
    return importAesKey(b64(raw));
  }

  // WS-3.2b: نقل مفاتيح الحساب بين أجهزة المالك نفسه — ECDH(جهاز المرسل، جهاز
  // المستقبل) + AES-GCM على نص خام (JSON الهوية). المرسل يشتمّل مفتاحه العام
  // في الحمولة ليميّز المستقبل مقام الاشتقاق، والمخدم ينقلها معتمًا فقط.
  async function wrapForDevice(senderPrivB64, senderPubB64, targetPubB64, plaintext) {
    const shared = await deriveShared(senderPrivB64, targetPubB64);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, shared, enc.encode(plaintext));
    return { wrapped_key: b64(ct), iv: b64(iv), sender_public_key: senderPubB64 };
  }
  async function unwrapFromDevice(wrapped, myPrivB64) {
    if (!wrapped || !wrapped.sender_public_key || !wrapped.wrapped_key || !wrapped.iv) throw new Error("bad wrap");
    const shared = await deriveShared(myPrivB64, wrapped.sender_public_key);
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: unb64(wrapped.iv) }, shared, unb64(wrapped.wrapped_key)
    );
    return dec.decode(pt);
  }

  // ===== M3.3: تغليفة الجهاز الهجينة dpqw1 — ECDH P-256 + ML-KEM-768 =====
  // نفس عقد الدمج الخادمي (server/pq.js hybridCombine): ikm = len32(ecdh)‖ecdh‖len32(kem)‖kem
  // بملح "yijeeb-pq-hybrid-v1" — التوافق عبر التنفيذات (WebCrypto/noble ↔ node:crypto)
  // مثبت باختبار متقاطع في server/tests/pq-rollout.test.js. الغلاف يبقى ضمن حقل d
  // في الحاوية نفسها (نافذة التوافق) — العميل القديم يتجاهله ويسقط للمسار الكلاسيكي.
  const PQ_VENDOR = () => (typeof window !== "undefined" && window.YijPQ) || null;
  function pqDeviceAvailable() {
    const p = PQ_VENDOR();
    return !!(p && typeof p.keygen === "function" && typeof p.encapsulate === "function");
  }
  function generatePQDeviceKeypair() {
    const p = PQ_VENDOR();
    if (!p) throw new Error("ML-KEM غير متاح — حزمة vendor غير محمّلة");
    const kp = p.keygen();
    return { pqPub: b64(kp.publicKey), pqSk: b64(kp.secretKey) }; // 1184 / 2400 بايت
  }
  // الدمج الهجين — مطابق حرفيًا لـhybridCombine الخادمي
  async function hybridKey(ecdhBitsU8, kemBytesU8, info) {
    const lp = (b) => {
      const out = new Uint8Array(4 + b.length);
      new DataView(out.buffer).setUint32(0, b.length);
      out.set(b, 4);
      return out;
    };
    const ikm = new Uint8Array(lp(ecdhBitsU8).length + lp(kemBytesU8).length);
    ikm.set(lp(ecdhBitsU8), 0);
    ikm.set(lp(kemBytesU8), lp(ecdhBitsU8).length);
    const base = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: enc.encode("yijeeb-pq-hybrid-v1"), info: enc.encode(String(info)) },
      base, 256
    );
    return crypto.subtle.importKey("raw", bits, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  }
  const DPQW_AAD = (kc, spk, tpk) =>
    enc.encode("yijeeb-dpqw1-v1|" + String(kc) + "|" + String(spk) + "|" + String(tpk));
  // الاختيار التلقائي (بلا إجراء مستخدم): الطرف لديه مفتاح PQ منشور + الحزمة متاحة
  function pickWrapPath(peer) {
    return !!(peer && peer.pqk && pqDeviceAvailable()) ? "dpqw1" : "classic";
  }
  async function wrapForDevicePQ(senderPrivB64, senderPubB64, targetEcdhPubB64, targetPQPubB64, plaintext) {
    const p = PQ_VENDOR();
    if (!p) throw new Error("ML-KEM غير متاح");
    const ecdhBits = await deriveSharedBits(senderPrivB64, targetEcdhPubB64);
    const { cipherText: kemCt, sharedSecret: kemSS } = p.encapsulate(unb64(targetPQPubB64));
    const key = await hybridKey(unb64(ecdhBits), kemSS, "yijeeb-device-wrap-dpqw1");
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const kc = b64(kemCt);
    const aad = DPQW_AAD(kc, senderPubB64, targetEcdhPubB64);
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, enc.encode(plaintext));
    return { wrapped_key: b64(ct), iv: b64(iv), kc, sender_public_key: senderPubB64, f: "dpqw1" };
  }
  async function unwrapFromDevicePQ(wrapped, myPrivB64, myPQSkB64, myPubB64) {
    if (!wrapped || !wrapped.kc || wrapped.f !== "dpqw1" || !myPubB64) throw new Error("bad dpqw1 wrap");
    const p = PQ_VENDOR();
    if (!p) throw new Error("ML-KEM غير متاح");
    const kemSS = p.decapsulate(unb64(wrapped.kc), unb64(myPQSkB64));
    const ecdhBits = await deriveSharedBits(myPrivB64, wrapped.sender_public_key);
    const key = await hybridKey(unb64(ecdhBits), kemSS, "yijeeb-device-wrap-dpqw1");
    // إعادة إنتاج AAD المرسل بالضبط: الهدف = مفتاح جهازي العام
    const aad = DPQW_AAD(wrapped.kc, wrapped.sender_public_key, myPubB64);
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: unb64(wrapped.iv), additionalData: aad }, key, unb64(wrapped.wrapped_key)
    );
    return dec.decode(pt);
  }

  // ===== X3DH (ADR-006): مفتاح توقيع ECDSA P-256 + تحقق المنحنى على العميل =====
  // مفتاح التوقيع مستقل عن هوية ECDH، وعلانيته مسجلة لدى الخادم لحساب واحد لا يتغير.
  async function genEcdsaKeypair() {
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    return { pub: b64(await crypto.subtle.exportKey("raw", kp.publicKey)), priv: b64(await crypto.subtle.exportKey("pkcs8", kp.privateKey)) };
  }
  async function importEcdsaPriv(pkcs8B64) {
    return crypto.subtle.importKey("pkcs8", unb64(pkcs8B64), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  }
  async function importEcdsaPub(rawB64) {
    return crypto.subtle.importKey("raw", unb64(rawB64), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  }
  // التوقيع بصيغة raw r||s (64 بايت) — متوافق مع dsaEncoding:ieee-p1363 الخادمي
  async function signEcdsaRaw(privPkcs8B64, msgBytes) {
    const key = await importEcdsaPriv(privPkcs8B64);
    return b64(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, msgBytes));
  }
  async function verifyEcdsaRaw(pubRawB64, sigB64, msgBytes) {
    try {
      const key = await importEcdsaPub(pubRawB64);
      const sig = unb64(sigB64);
      if (sig.length !== 64) return false;
      return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, msgBytes);
    } catch { return false; }
  }
  // تحقق نقطة P-256 على العميل (نفس قاعدة الخادم — BigInt بلا اعتماديات):
  // raw 65 بايت 0x04‖X‖Y مع y² ≡ x³ − 3x + b (mod p)
  const P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFFn;
  const P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604Bn;
  function isValidP256Raw(pubB64) {
    if (typeof pubB64 !== "string" || !pubB64.length || pubB64.length > 200) return false;
    let raw;
    try { raw = Uint8Array.from(atob(String(pubB64)), (c) => c.charCodeAt(0)); } catch { return false; }
    if (raw.length !== 65 || raw[0] !== 0x04) return false;
    try {
      const x = BigInt("0x" + Array.from(raw.slice(1, 33)).map((b) => b.toString(16).padStart(2, "0")).join(""));
      const y = BigInt("0x" + Array.from(raw.slice(33)).map((b) => b.toString(16).padStart(2, "0")).join(""));
      if (x <= 0n || x >= P256_P || y <= 0n || y >= P256_P) return false;
      const lhs = (y * y) % P256_P;
      const rhs = ((x * x % P256_P) * x + P256_P - 3n * x + P256_B) % P256_P;
      return lhs === rhs;
    } catch { return false; }
  }
  // معرّف مفتاح قصير فريد (kid): أول 16 حرف hex من SHA-256 على bytes المفتاح
  async function kidFor(pubB64) {
    const fp = await sha256Hex(pubB64);
    return fp.slice(0, 16);
  }

  async function encryptFile(key, arrayBuffer) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, arrayBuffer);
    return { ciphertext: ct, iv: b64(iv) };
  }
  async function decryptFile(key, ctBuf, ivB64) {
    return crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(ivB64) }, key, ctBuf);
  }

  // درس المراجعة 2026-12-19: iterations من حمولة خارجية بلا حدود ⇒ DoS (مليارات
  // الدورات تُجمّد الاستعادة دقائق) أو إضعاف KDF (دورة واحدة تجعل كسر رمز
  // الاستعادة رخيصًا لو سُرّبت النسخة). الحدود: 100000 حدًا أدنى حقيقيًا،
  // و4000000 حدًا أعلى يمكّن تشديدًا مستقبليًا مشروعًا ويُبقي الاستعادة
  // محدودة الزمن (~ثوانٍ). خارج النطاق ⇒ رَمي، لا صمت. القيمة المنشأة 600000.
  const PBKDF2_MIN_ITERATIONS = 100000;
  const PBKDF2_MAX_ITERATIONS = 4000000;
  async function deriveBackupKey(recoveryCode, saltB64, iterations) {
    if (!Number.isInteger(iterations) || iterations < PBKDF2_MIN_ITERATIONS || iterations > PBKDF2_MAX_ITERATIONS) {
      throw new Error("عدد دورات PBKDF2 خارج النطاق المسموح (" + PBKDF2_MIN_ITERATIONS + "–" + PBKDF2_MAX_ITERATIONS + ") — رفض نسخة احتياطية مشكوك فيها");
    }
    const base = await crypto.subtle.importKey("raw", enc.encode(recoveryCode), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: unb64(saltB64), iterations: it, hash: "SHA-256" },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
    );
  }
  function generateRecoveryCode() {
    const bytes = crypto.getRandomValues(new Uint8Array(24));
    const hex = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
    return hex.match(/.{8}/g).join("-");
  }
  async function createKeyBackup(recoveryCode, keys, opts) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const saltB64 = b64(salt);
    const iterations = 600000;
    const backupKey = await deriveBackupKey(recoveryCode, saltB64, iterations);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    // v2 (M2.4): ربط سياق الحساب — AAD يمنع عرض النسخة المخترقة/المنقولة في
    // سياق حساب آخر: أي تحريف بالغلاف أو باسم الحساب يفشل فك GCM فورًا.
    const aad = opts && opts.aad != null ? enc.encode("yijeeb-backup-v2|" + String(opts.aad)) : null;
    const ct = await crypto.subtle.encrypt(
      aad ? { name: "AES-GCM", iv, additionalData: aad } : { name: "AES-GCM", iv },
      backupKey, enc.encode(JSON.stringify(keys))
    );
    return aad
      ? { v: 2, ciphertext: b64(ct), iv: b64(iv), salt: saltB64, iterations, aad: String(opts.aad) }
      : { ciphertext: b64(ct), iv: b64(iv), salt: saltB64, iterations };
  }
  async function restoreFromBackup(recoveryCode, payload, opts) {
    const backupKey = await deriveBackupKey(recoveryCode, payload.salt, payload.iterations);
    // v2: لا سياق معلَن = فك بسياق الغلاف نفسه (مسار الاستعادة المحلي)؛
    // سياق مُصرَّح به لا يطابق المربوط = فشل GCM صريح (رفض نسخة مخترقة/منقولة).
    const isV2 = payload && payload.v === 2 && payload.aad != null;
    const aadBytes = isV2
      ? enc.encode("yijeeb-backup-v2|" + (opts && opts.aad != null ? String(opts.aad) : payload.aad))
      : null;
    const pt = await crypto.subtle.decrypt(
      aadBytes
        ? { name: "AES-GCM", iv: unb64(payload.iv), additionalData: aadBytes }
        : { name: "AES-GCM", iv: unb64(payload.iv) },
      backupKey, unb64(payload.ciphertext)
    );
    return JSON.parse(dec.decode(pt));
  }

  // رقم الأمان (P0-1): بصمة SHA-256 لمفتاحي المحادثة مرتبين — قابلة للمقارنة يدويًا
  async function sha256Hex(text) {
    const buf = await crypto.subtle.digest("SHA-256", enc.encode(String(text)));
    return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  async function safetyNumber(myPublicKey, peerPublicKey) {
    const a = String(myPublicKey || ""), b = String(peerPublicKey || "");
    if (!a || !b) return null;
    const [x, y] = [a, b].sort();
    return sha256Hex("yijeeb-safety-v1|" + x + "|" + y);
  }

  // التقنية 3: رمز الأمان بـ 5 كلمات — تمثيل بشري لنفس بصمة safetyNumber،
  // فالطرفان يريان نفس الكلمات ويقارنهما بصريًا لكشف MITM. تُشتق من البصمة
  // نفسها (10 بايتات → 5 فهارس 16-بت على قائمة 256 كلمة عربية فريدة).
  // YJ-08: 5 كلمات × 8 بت = 40 بت إنتروبيا (كانت 3 كلمات = 24 بت) — رفع كلفة التخمين العنيف للرمز
  async function safetyWords(myPublicKey, peerPublicKey, wordList) {
    const list = wordList
      || (typeof window !== "undefined" && window.YijWords)
      || (typeof require === "function" ? (() => { try { return require("./words-ar.js"); } catch { return null; } })() : null);
    if (!list || !list.length) throw new Error("قائمة كلمات رمز الأمان غير متاحة");
    const fp = await safetyNumber(myPublicKey, peerPublicKey);
    if (!fp) throw new Error("المفتاحان مطلوبان لرمز الأمان");
    const words = [];
    for (let i = 0; i < 5; i++) {
      const byteHi = parseInt(fp.slice(i * 4, i * 4 + 2), 16);
      const byteLo = parseInt(fp.slice(i * 4 + 2, i * 4 + 4), 16);
      words.push(list[((byteHi << 8) | byteLo) % list.length]);
    }
    return words;
  }

  // التقنية 1: قفل الهوية المحلية — PBKDF2-SHA256 (600k افتراضيًا) + AES-GCM
  async function derivePasswordKey(password, saltB64, iterations = 600000) {
    const base = await crypto.subtle.importKey("raw", enc.encode(String(password)), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: unb64(saltB64), iterations, hash: "SHA-256" },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
    );
  }
  async function encryptJson(key, obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(obj)));
    return { ct: b64(ct), iv: b64(iv) };
  }
  async function decryptJson(key, payload) {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(payload.iv) }, key, unb64(payload.ct));
    return JSON.parse(dec.decode(pt));
  }

  // ===== F4 — تقنية 1: إبهام التاريخ (date obfuscation) =====
  // إزاحة منتظمة بين −5 و+5 أيام تُرسم عشوائيًا لكل رسالة؛ الطابع المضبب يُخزَّن
  // ويعرض، والفرز الفعلي يبقى من معرف الرسالة المزايي فلا يتأثر الترتيب.
  // النافذة ±6 أيام للتحقق الخادمي (هامش السنة الكبيسة).
  const TS_WINDOW_DAYS = 5;
  const TS_DAY_MS = 86400000;
  const TS_VALIDATE_WINDOW_MS = 6 * TS_DAY_MS;
  function obfuscateTs(realTs) {
    const t = Number(realTs);
    if (!Number.isFinite(t) || t <= 0) throw new Error("bad timestamp");
    // إزاحة صحيحة موزعة بانتظام على [−5, +5] أيام — انحياز صفر بالبناء
    const offsetDays = Math.floor(Math.random() * (2 * TS_WINDOW_DAYS + 1)) - TS_WINDOW_DAYS;
    return t + offsetDays * TS_DAY_MS;
  }
  function isPlausibleTs(ts, nowTs) {
    const t = Number(ts), now = Number(nowTs);
    if (!Number.isInteger(t) || t <= 0 || !Number.isFinite(now)) return false;
    return Math.abs(t - now) <= TS_VALIDATE_WINDOW_MS;
  }

  // ===== F4 — تقنية 3: الحشو بفئات (padding buckets) =====
  // الحشو على النص الصريح قبل التشفير (نمط SimpleX): الغلاف JSON يُلف في حاوية
  // {v:3, n, c} حيث c = الغلاف + حشو عشوائي وأ n = طول الغلاف بالأحرف — فالرأس
  // نفسه داخل التشفير ولا يرى الخادم إلا طول النص المعتم المشتق من الدلو.
  // الدلولات [512B, 1K, 4K, 16K] تقاس بالبايتات UTF-8؛ فوق أكبر دلو بلا حشو.
  const PADDING_BUCKETS = [512, 1024, 4096, 16384];
  const B64_FILLER_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  function pickBucket(byteLen, buckets, targetIndex) {
    const list = Array.isArray(buckets) && buckets.length ? buckets : PADDING_BUCKETS;
    if (targetIndex != null) {
      // تقنية 7: دلو محدد حسب النوع — إن لم يستوعب الحجم الحقيقي يرقى لأول دلو يفي
      const wanted = list[Math.min(Math.max(0, targetIndex), list.length - 1)];
      if (wanted > byteLen) return wanted;
    }
    const fit = list.find((b) => b > byteLen);
    return fit || 0; // 0 = فوق أكبر دلو: بلا حشو
  }
  // YJ-15 (CodeQL biased-cryptographic-random): سحب فهرس الحشو بأخذ عينات الرفض —
  // 64 تقسم 256 فلا انحياز فعلي اليوم، لكن النمط الصريح يضمن الانتظام
  // لأي طول قائمة مستقبلي لم يقسم 256
  function fillerIndex(n) {
    const limit = 256 - (256 % n);
    let v;
    do { v = crypto.getRandomValues(new Uint8Array(1))[0]; } while (v >= limit);
    return v % n;
  }
  function padToBucket(plaintextJson, buckets = PADDING_BUCKETS, targetIndex = null) {
    const s = String(plaintextJson);
    const charLen = s.length;
    const byteLen = (typeof TextEncoder !== "undefined" ? new TextEncoder().encode(s).length : charLen);
    const target = pickBucket(byteLen, buckets, targetIndex);
    if (!target) {
      return { container: JSON.stringify({ v: 3, n: charLen, c: s }), bucket: 0, realLen: byteLen };
    }
    let filler = "";
    while (filler.length < target - byteLen) {
      filler += B64_FILLER_CHARS[fillerIndex(B64_FILLER_CHARS.length)];
    }
    return { container: JSON.stringify({ v: 3, n: charLen, c: s + filler }), bucket: target, realLen: byteLen };
  }
  function unpadFromBucket(containerJson) {
    const obj = JSON.parse(containerJson);
    if (!obj || obj.v !== 3 || typeof obj.c !== "string" || !Number.isInteger(obj.n) || obj.n < 0 || obj.n > obj.c.length) {
      throw new Error("bad padded container");
    }
    return obj.c.slice(0, obj.n);
  }
  function isPaddedContainer(text) {
    if (typeof text !== "string" || text[0] !== "{") return false;
    try {
      const o = JSON.parse(text);
      return o && o.v === 3 && typeof o.c === "string" && Number.isInteger(o.n);
    } catch { return false; }
  }

  return {
    genKeypair, deriveShared, deriveSharedBits, encrypt, decrypt,
    generateGroupKey, exportAesKey, importAesKey,
    wrapGroupKeyForMember, unwrapGroupKey, groupKeyAAD, GK_V2_PREFIX,
    wrapForDevice, unwrapFromDevice,
    pqDeviceAvailable, generatePQDeviceKeypair, pickWrapPath,
    wrapForDevicePQ, unwrapFromDevicePQ, hybridKey,
    genEcdsaKeypair, signEcdsaRaw, verifyEcdsaRaw, isValidP256Raw, kidFor,
    encryptFile, decryptFile,
    deriveBackupKey, generateRecoveryCode, createKeyBackup, restoreFromBackup,
    sha256Hex, safetyNumber, safetyWords,
    derivePasswordKey, encryptJson, decryptJson,
    obfuscateTs, isPlausibleTs, padToBucket, unpadFromBucket, isPaddedContainer,
    TS_WINDOW_DAYS, PADDING_BUCKETS,
    b64, unb64,
  };
});
