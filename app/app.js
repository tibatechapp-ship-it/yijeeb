const $ = (id) => document.getElementById(id);
const state = {
  token: localStorage.getItem("yijeeb_token"),
  refresh: null, // YJ-11: رمز التحديث — يُحمّل في الإقلاع حسب النطاق (لا متاح للـProxy الواجهي)
  user: null,
  socket: null,
  myKeys: null,
  convs: [],
  activeConv: null,
  activeKey: null,
  activeKeyVersion: 1,
  envCache: new Map(),
  online: new Set(),
  replyTo: null,
  locale: localStorage.getItem("yijeeb_locale") || "ar",
  keyWrapSynced: false, // WS-3.2b: مزامنة تغليفات المفاتيح — مرة واحدة لكل جلسة
  x3dhPending: {}, // ADR-006: رأس تأسيس X3DH لكل محادثة — يُرفق بكل رسائل الخيط بإبقاء مقصود (محوه مبكرًا قد يفقد الطرف المتأخر فرصة التأسيس في سباق التأسيس المتبادل)؛ المستلم يتجاهله بعد التأسيس
  keyTransferDone: false, // WS-3.2b: هذا الجهاز استلم مفاتيح الحساب من جهاز آخر
  ratchetReady: false, // WS-3.4: خيط الرتشة للمحادثة الحالية جاهز للإرسال
  ratchetEstablishFailed: {}, // P0 مراجعة 2026-12: فشل تأسيس الرتشة {convId: reason} — sealEnvelope يمنع الإرسال بدل الخفض الصامت
};
// F5-ت9-ب: كياش تغليفات الأجهزة — أجهزتي (لكل جلسة) وأجهزة الطرف (لكل DM)
state.ownDevKeys = null;
state.peerDevKeys = {};
// N6: مرشح القائمة النشط + المثبتات المحلية (خريطة {convId: ts} على الجهاز حصرًا)
state.listFilter = "all";
state.pins = {};
// N5: التسميات المحلية المشفرة (خريطة {convId: {l, ts}} تُخزّن مشفرة على الجهاز حصرًا)
state.labels = {};
// درس المراجعة 2026-12-16 (مفاتيح المجموعات): كاش مفاتيح الإصدارات السابقة
// runtime — مفاح "convId:version" → CryptoKey (أو null لفك فاشل سلبي)
state.keyCache = new Map();
state.gkvFetched = new Set(); // محادثات جُلب فائض إصداراتها هذه الجلسة
// WS-X: بدل كشف window.state الكامل — واجهة قراءة فقط بحقول مسموحة تحديدًا.
// الوحدات الأولى-party (assistant/agents) بحاجة فعلية إلى مفاتيح التشفير لتشفير
// المسودة من الجهاز؛ التوكن مستبعد صراحة من الواجهة (مصدره localStorage فقط)،
// والخط الدفاعي الحقيقي ضد أي سكربت غريب هو CSP بلا unsafe-inline ولا origins خارجية.
window.state = new Proxy({}, {
  get(_, k) {
    switch (k) {
      case "locale": case "user": case "convs": case "online":
      case "activeConv": case "activeKey": case "activeKeyVersion":
      case "socket": case "myKeys": case "ratchetReady":
        return state[k];
      default:
        return undefined; // token وأي شيء آخر: غير مكشوف عبر window
    }
  },
});
// علم جاهزية بلا بيانات حساسة — لاختبارات E2E
window.__ready = { conv: false, key: false, socket: false };
// F4-ت4: خريطة أعضاء المجموعات (معرف → اسم) لعرض المرسل من داخل الحمولة المشفرة
state.membersMap = state.membersMap || {};
applyI18n(state.locale);
document.documentElement.dataset.theme = localStorage.getItem("yijeeb_theme") || "dark";

// ===== IndexedDB =====
// ت17: اسم القاعدة قابل للتبديل — الجلسة المخادعة تعمل على قاعدة مستقلة (yijeeb-decoy)
// فلا يُقرأ أي بيانات الحساب الحقيقي فيها ولا العكس
let idbDbName = "yijeeb";
async function idbPut(key, val) {
  return new Promise((res, rej) => {
    const req = indexedDB.open(idbDbName, 1);
    req.onupgradeneeded = () => req.result.createObjectStore("kv");
    req.onsuccess = () => {
      const tx = req.result.transaction("kv", "readwrite");
      tx.objectStore("kv").put(val, key);
      tx.oncomplete = res;
      tx.onerror = () => rej(tx.error);
    };
    req.onerror = () => rej(req.error);
  });
}
async function idbGet(key) {
  return new Promise((res, rej) => {
    const req = indexedDB.open(idbDbName, 1);
    req.onupgradeneeded = () => req.result.createObjectStore("kv");
    req.onsuccess = () => {
      const tx = req.result.transaction("kv", "readonly");
      const g = tx.objectStore("kv").get(key);
      g.onsuccess = () => res(g.result);
      g.onerror = () => rej(g.error);
    };
    req.onerror = () => rej(req.error);
  });
}
async function idbDel(key) {
  return new Promise((res, rej) => {
    const req = indexedDB.open(idbDbName, 1);
    req.onupgradeneeded = () => req.result.createObjectStore("kv");
    req.onsuccess = () => {
      const tx = req.result.transaction("kv", "readwrite");
      tx.objectStore("kv").delete(key);
      tx.oncomplete = res;
      tx.onerror = () => rej(tx.error);
    };
    req.onerror = () => rej(req.error);
  });
}

// ت17: تخزين الجلسة حسب النطاق — الحقيقي في localStorage، والمخادع في قاعدته المستقلة
// (لا تلامس بين الرموز — وإلا فسد الغرض)
let appScope = null; // null = الحساب الحقيقي | "decoy" = الجلسة المخادعة
// W3 (FE-002/P1-5 + مراجعة Gemini): الجلسة الحقيقية — رمز الوصول في sessionStorage
// (يعيش مع التبويب لا للأبد)، ورمز التحديث في كوكي HttpOnly حصرًا (سكربت الصفحة
// لا يقرؤه أبدًا؛ الخادم يفضّل رمز الجسم للجلسة المخادعة). النسخ النصية القديمة
// في localStorage تُقرأ عند الإقلاع للترحيل أحادي الاستخدام ثم تُمحى.
function saveSessionToken(tk) {
  if (appScope === "decoy") idbPut("decoyToken", tk).catch(() => {});
  else {
    try { sessionStorage.setItem("yijeeb_token", tk); } catch { /* وضع خصوصي */ }
    localStorage.removeItem("yijeeb_token"); // ترحيل النسخة الدائمة القديمة
  }
}
function clearSessionToken() {
  if (appScope === "decoy") idbDel("decoyToken").catch(() => {});
  else { try { sessionStorage.removeItem("yijeeb_token"); } catch { /* */ } localStorage.removeItem("yijeeb_token"); }
}
// YJ-11 (ADR-008): رمز التحديث بنفس مبدأ النطاقين — لا تلامس بين الحقيقي والمخادع
function saveRefreshToken(tk) {
  if (appScope === "decoy") idbPut("decoyRefresh", tk).catch(() => {});
  else localStorage.removeItem("yijeeb_refresh"); // الكوكي يحمل الحقيقي — النسخة النصية تُمحى
}
function clearRefreshToken() {
  if (appScope === "decoy") idbDel("decoyRefresh").catch(() => {});
  else localStorage.removeItem("yijeeb_refresh");
}
// YJ-11 (ADR-008): صلاحية توكن الوصول عبر YijUtil.jwtMsLeft — الحزمة النقية المستخرجة (ADR-010 م2)
// ===== YJ-11 (ADR-008): التجديد المركزي بsingle-flight =====
// كل مسارات 401 المتزامنة تنتظر نفس الوعد — لا سباق دوران داخل التبويب.
// العائد: "ok" = زوج جديد مُخزّن | "dead" = رمز التحديث ميت (أو غائب) ⇒ خروج |
// "transient" = خطأ شبكة/خادم عابر — يُحتفظ بالرمز لمحاولة لاحقة.
let refreshInFlight = null;
async function refreshAccessToken() {
  // W3: الجلسة المخادعة بلا رمز = ميتة؛ الحقيقية بلا رمز جسم = الكوكي HttpOnly يحملها
  if (appScope === "decoy" && !state.refresh) return "dead";
  if (refreshInFlight) return refreshInFlight;
  refreshInFlight = (async () => {
    try {
      const r = await fetch("/api/auth/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh: state.refresh }),
      });
      if (!r.ok) {
        // رفض الخادم صريحًا (401/429 عاجز): العائلة ميتة أو مجرمة — الرمز الحالي يُمحى
        if (r.status === 401) {
          state.refresh = null; clearRefreshToken();
          return "dead";
        }
        return "transient"; // 429/5xx: لا نمحو شيئًا — السبب عابر
      }
      const data = await r.json().catch(() => null);
      if (!data || !data.token || !data.refresh) return "transient";
      state.token = data.token;
      state.refresh = data.refresh;
      saveSessionToken(data.token);
      saveRefreshToken(data.refresh);
      // الاتصال الحي يعيد مصافحة الـauth عند كل محاولة إعادة اتصال — حدّثه ليعمل أي إتصال لاحق
      if (state.socket) state.socket.auth = { token: state.token };
      return "ok";
    } catch { return "transient"; }
    finally { setTimeout(() => { refreshInFlight = null; }, 0); }
  })();
  return refreshInFlight;
}
// التجديد الاستباقي: يُجرى قبل بقاء التوكن أقل من 5 دقائق — يبقى توكن الـWS والمرفقات حيًا دائمًا
const REFRESH_MARGIN_MS = 5 * 60 * 1000;
async function ensureFreshToken() {
  if (!state.token) return true;
  if (YijUtil.jwtMsLeft(state.token) > REFRESH_MARGIN_MS) return true;
  const out = await refreshAccessToken();
  return out === "ok" || out === "transient";
}
// ===== F4-ت5: صندوق صادر متين (IndexedDB) + ACK خادمي + إعادة إرسال عند العودة =====
// كل رسالة تُسجّل قبل الإرسال؛ يُحذف منها عند وصول ACK بمعرف الخادم؛ عند القطع
// تُدار إعادة الاتصال بتراجع مضاعف مع عشوائية (Socket.IO)، وعند العودة يُعاد إرسال
// غير المؤكد ثم تُجلب ما فات خلال الانقطاع (تحديث المحادثة النشطة والقائمة).
function newLocalId() {
  return (crypto.randomUUID ? crypto.randomUUID() : "l" + Date.now().toString(36) + Math.random().toString(36).slice(2, 12));
}
async function outboxAll() {
  try { return (await idbGet("outbox")) || []; } catch { return []; }
}
async function outboxSave(list) {
  try { await idbPut("outbox", list); } catch { /* الصندوق اختياري — الإرسال لا يتوقف عنه */ }
}
async function outboxAdd(entry) {
  const list = await outboxAll();
  list.push(entry);
  await outboxSave(list);
}
async function outboxRemove(localId) {
  const list = (await outboxAll()).filter((e) => e.localId !== localId);
  await outboxSave(list);
}
let outboxFlushing = false;
async function flushOutbox() {
  if (outboxFlushing || !state.socket || !state.socket.connected) return;
  outboxFlushing = true;
  try {
    const list = await outboxAll();
    const keep = [];
    // إرسال متتابع بمسافة صغيرة — احترام حد المعدل الخادمي (20/10ث)
    for (const e of list) {
      if (!state.socket.connected) { keep.push(e); continue; }
      e.tries = (e.tries || 0) + 1;
      if (e.tries > 12) continue; // استسلام بعد 12 محاولة — مرفوضة حتميًا (مفتاح قديم مثلًا)
      state.socket.emit("message", e.payload);
      keep.push(e);
      // جولة 2026-12 (RV-ع6): إيقاع 550ms — كان 300ms يعني ~33/10ث فوق حد الخادم 20/10ث
      // فتُرفض دفعات الصندوق بـrate_limit وتُحرق محاولاتها بلا فائدة
      await new Promise((r) => setTimeout(r, 550));
    }
    await outboxSave(keep); // المرسلة تبقى حتى ACK — إعادة الإرسال مكررة-آمنة (dedupe خادمي)
  } finally {
    outboxFlushing = false;
  }
}
// F4-ت7: تأخير إرسال عشوائي اختياري (0–2 ث) خلف إعداد المستخدم — يكسر الارتباط الزمني
function sendJitterMs() {
  return localStorage.getItem("yijeeb_jitter") === "1" ? Math.floor(Math.random() * 2000) : 0;
}
// إرسال رسالة عبر الصندوق: تسجيل ← تأخير اختياري ← إرسال
async function emitWithOutbox(payload) {
  const entry = { localId: payload.localId, payload, createdAt: Date.now(), tries: 0 };
  await outboxAdd(entry);
  const wait = sendJitterMs();
  const send = () => {
    if (state.socket && state.socket.connected) state.socket.emit("message", payload);
    // غير متصل؟ يبقى في الصندوق ويُعاد إرساله عند العودة (flushOutbox)
  };
  if (wait) setTimeout(send, wait); else send();
}

// ===== التقنية 1: قفل الهوية المحلية (تشفير التخزين المحلي) =====
// المفتاح الخاص في المتصفح هو "قاعدة البيانات المحلية" للهوية — خيار القفل
// يشفّره AES-256-GCM بمفتاح PBKDF2 (crypto.subtle) من عبارة القفل؛
// عبارة القفل في الذاكرة فقط ولا تُخزن أبدًا.
let identityLockPass = null;
// W3 (CR-009/P1-6): المنطق مستخرج إلى app/identity-store.js — قابل للاختبار
// بعقد node يفشل على أي كتابة نصية صريحة للمسار الافتراضي (شرط قبول P1-6)
const identityStore = YijIdentityStore.create({
  idb: { get: idbGet, put: idbPut, del: idbDel },
  vault: typeof YijVault !== "undefined" ? YijVault : null,
  crypto: YijCrypto,
  alert, prompt, t,
});
async function storeKeypair(kp) { return identityStore.store(kp); }
async function loadKeypair() {
  const { kp } = await identityStore.load();
  identityLockPass = identityStore.lockPass();
  return kp;
}
function updateLockUi() {
  const en = $("lock-enable-btn"), dis = $("lock-disable-btn"), st = $("lock-status");
  if (!en || !dis || !st) return;
  const locked = !!identityLockPass;
  en.classList.toggle("hidden", locked);
  dis.classList.toggle("hidden", !locked);
  st.textContent = t(locked ? "lockEnabled" : "lockDisabled");
}

// ===== API =====
// YJ-11 (ADR-008): عند رفض 401 بسبب انتهاء توكن الوصول (code: token_expired) فقط،
// يُجدد الزوج بصمت مرّة واحدة ثم يُعاد الطلب — باقي الأسباب (إبطال/إصدار قديم)
// تبقى سلوك الخروج القديم. مسارات fetch وXHR الخاصة بالمرفقات تحميها
// التجديد الاستباقي (ensureFreshToken) بدل تعميم الزوج عليها.
async function api(path, opts = {}) {
  const call = async () => {
    const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
    if (state.token) headers.Authorization = "Bearer " + state.token;
    const r = await fetch(path, { ...opts, headers });
    const data = await r.json().catch(() => ({}));
    return { r, data };
  };
  let out = await call();
  // W3 (FE-002): التعافي الذاتي يعمل بالرمز في الذاكرة أو بالكوكي HttpOnly —
  // بعد إعادة التحميل state.refresh فارغ والكوكي يحمل الجلسة (النطاق الحقيقي)
  if (out.r.status === 401 && out.data && out.data.code === "token_expired" && (state.refresh || appScope !== "decoy")) {
    const renewed = await refreshAccessToken();
    if (renewed === "ok") out = await call();
    else if (renewed === "dead") {
      state.token = null; clearSessionToken();
      throw new Error("unauthorized");
    }
    // transient: أطلق الخطأ الأصلي — المحاولة القادمة تعيد التجديد
  }
  if (!out.r.ok) throw new Error(out.data.error || `HTTP ${out.r.status}`);
  return out.data;
}

// ===== helpers =====
// الدوال النقية (jwtMsLeft/avColor/fmtSize/fmtDur/formatSafety/urlB64ToUint8Array) انتقلت إلى
// util-core.js (ADR-010 م2) وتُستهلك هنا عبر YijUtil.* — الدوال المرتبطة بالـDOM تبقى أدناه.
function makeAvatar(name, sm) {
  const d = document.createElement("div");
  d.className = "avatar" + (sm ? " sm" : "");
  d.style.background = YijUtil.avColor(name);
  d.textContent = (name || "?").slice(0, 2).toUpperCase();
  return d;
}
function fmtTime(ts) {
  return new Date(ts).toLocaleTimeString(state.locale, { hour: "2-digit", minute: "2-digit" });
}
function mkEl(tag, cls, txt) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (txt !== undefined) e.textContent = txt;
  return e;
}
// QR محلي (المكتبة في /vendor/qrcode.js) — بلا خدمات خارجية
function qrDataUrl(text, size = 200) {
  try {
    if (typeof qrcode !== "function") return "";
    const qr = qrcode(0, "M");
    qr.addData(String(text));
    qr.make();
    const count = qr.getModuleCount();
    const cell = Math.max(2, Math.floor(size / count));
    const px = cell * count;
    const canvas = document.createElement("canvas");
    canvas.width = px; canvas.height = px;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff"; ctx.fillRect(0, 0, px, px);
    ctx.fillStyle = "#042F2E";
    for (let y = 0; y < count; y++) {
      for (let x = 0; x < count; x++) {
        if (qr.isDark(y, x)) ctx.fillRect(x * cell, y * cell, cell, cell);
      }
    }
    return canvas.toDataURL("image/png");
  } catch { return ""; }
}
function trError(m) {
  const map = {
    "wrong credentials": "errWrongCreds", "username taken": "errNameTaken",
    "too many attempts": "errMany", "unauthorized": "errSession",
    "invalid 2fa code": "twoFaWrong", "2FA already enabled": "twoFaAlready",
    "public key already registered": "errKeyRegistered", "address not found": "errSession",
    "run setup first": "twoFaSetupFirst", "2FA not enabled": "twoFaNotEnabled",
    "session not found": "sessionNotFound",
  };
  if (map[m]) return t(map[m]);
  if (m.includes("bad username")) return t("errName");
  if (m.includes("bad password")) return t("errPass");
  return m;
}

// KWAEN-4 (FE-004): تهريب HTML لكل نص يُحقن عبر innerHTML — النمط يمنع انزلاق
// ترجمة/بيانات مستقبلية تحوي وسومًا (القوالب الحالية first-party ثابتة فقط)
function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// KWAEN-4 (CR-002): التحقق العنواني قبل لفّ أي مفتاح لمفتاح عام قادم من الخادم —
// العنوان = SHA-256(pubkey) مثبت خادمًا وعميلًا. خادم مخترق يستبدل public_key عضو
// يكشفه عدم تطابق الاشتقاق فلا يُلف له مفتاح المجموعة/القصة أبدًا (كان يُلف بلا فحص).
// CR-013 (الموجة الثانية): deriveAddress غير متزامن — كان الاستدعاء بلا await
// يقارن Promise===string فيعيد false دائمًا (رفض شامل يكسر لفّ المجموعات).
// المنطق الآن في app/tofu.js الموحدة (YijTofu) بعقود node تلتقط انزلاق المزامنة.
async function peerKeyVerified(publicKey, address) {
  return YijTofu.shouldTrustPeer(publicKey, address, (pk) => YijIdentity.deriveAddress(pk));
}

// ===== envelope E2EE =====
// WS-3.4: محادثات DM تُغلّف عبر Double Ratchet (سرية أمامية) — الخادم ينقل
// الحمولة معتمًا؛ الترويسة داخل حقل النص بشكل JSON{v:2}، والباقي بالمسار القديم.
function ratchetSKFor(conv) {
  return YijCrypto.deriveSharedBits(state.myKeys.privateKey, conv.peerPublicKey);
}
function myThreadId() { return ensureDeviceId(); }

// ===== X3DH (ADR-006) — طبقة التخزين والتزويد مستخرجة إلى prekeys.js (ADR-010 م2) =====
// تخزين الخصوصيات + مفتاح التوقيع + تزويد SPK/OPK + جلب bundle الند: YijPrekeys (UMD،
// بارامترات صريحة { state, api, ensureDeviceKeypair } — بلا حالة عالمية للوحدة،
// ومختبَر معزولًا في tests/prekeys-module.test.js بالتشفير الحقيقي).
// نواة الأغلفة والرتشة أدناه (tryEstablishX3DH وما بعدها) بقيت هنا مؤقتًا —
// مرشحة للمرحلة التالية بعد فصل ذاكرة الحالة (جرد م1 حزمة 8).
YijPrekeys.init({ state, api, ensureDeviceKeypair });

// تأسيس البادئ — bundle سليم فقط؛ أي فشل يعيد null (المسار القديم).
// تدقيق التقرير الخارجي (P1): فشل تحقق أمني (توقيع SPK / شكل المفتاح) ≠ غياب
// حزمة — الأول يُعلَّم على state.x3dhVerifyFailed ليمرّ ensureRatchetThreads
// بحاجز مرئي صريح بدل رجوع صامت للمسار الأقل حماية.
async function tryEstablishX3DH(conv) {
  const b = await YijPrekeys.fetchPeerBundle(conv.peerPublicKey);
  if (!b) return null;
  if (!b.spk || !b.signing_pubkey) throw new Error("x3dh: bundle ناقص الحقول");
  if (!YijCrypto.isValidP256Raw(b.spk.spki)) throw new Error("x3dh: SPK خارج المنحنى");
  if (!await YijCrypto.verifyEcdsaRaw(b.signing_pubkey, b.spk.sig, YijCrypto.unb64(b.spk.spki))) throw new Error("x3dh: توقيع SPK غير صالح");
  const ek = await YijCrypto.genKeypair();
  const sk = await YijRatchet.x3dhInitiator({
    ikPriv: state.myKeys.privateKey, ikPeerPub: conv.peerPublicKey,
    ekPriv: ek.privateKey, spkPeerPub: b.spk.spki,
    opkPeerPub: b.opk ? b.opk.spki : null,
  });
  const st0 = await YijRatchet.initInitiator(sk, b.spk.spki); // DHr = SPK_B حسب المواصفة
  const header = { v: 1, ek: ek.publicKey, spk: b.spk.kid, opk: b.opk ? b.opk.kid : null };
  return { state: st0, header };
}
// تأسيس المستجيب برأس أول رسالة — الخصوصية المستهلكة (OPK) تُحذف فورًا:
// استخدام ثانٍ = رفض صارم (لا مسار قديم صامت فوق رأس تأسيس حاضر)
async function establishX3DHResponder(conv, hdr) {
  try {
    if (!hdr || hdr.v !== 1 || typeof hdr.ek !== "string" || typeof hdr.spk !== "string") return null;
    const spkRec = await YijPrekeys.obtainPrekeyPriv("spk", hdr.spk);
    if (!spkRec || !spkRec.priv) return null;
    let opkRec = null;
    if (hdr.opk) {
      opkRec = await YijPrekeys.obtainPrekeyPriv("opk", hdr.opk);
      if (!opkRec || !opkRec.priv) return null;
      await YijPrekeys.prekeyStoreDel("opk:" + hdr.opk); // الاستهلاك — لا استخدام ثانٍ
    }
    const sk = await YijRatchet.x3dhResponder({
      spkPriv: spkRec.priv, ikPriv: state.myKeys.privateKey,
      ikPeerPub: conv.peerPublicKey, ekPeerPub: hdr.ek,
      opkPriv: opkRec ? opkRec.priv : null,
    });
    return await YijRatchet.initResponder(sk, { publicKey: spkRec.spki, privateKey: spkRec.priv });
  } catch { return null; }
}

// يبني خيط الجهاز المحلي عند فتح DM — يُنشأ مرة واحدة ويُخزّن محليًا فقط
async function ensureRatchetThreads(conv) {
  if (!conv || conv.type !== "dm" || !conv.peerPublicKey || !state.myKeys || typeof YijRatchet === "undefined") return false;
  // P0 مراجعة 2026-12: علم الفشل يُمسح عند كل محاولة فتح — آخر محاولة هي الفيصل
  if (state.ratchetEstablishFailed) delete state.ratchetEstablishFailed[conv.id];
  try {
    let mine = await YijRatchet.loadState(conv.id, myThreadId());
    if (!mine) {
      // X3DH أولًا (ADR-006) — null هنا يعني فقط «لا bundle موثق» (لا دعم لدى الطرف)
      // فالمسار القديم ECDH(هوية،هوية) مشروع؛ أما رَمي tryEstablishX3DH (شبكة/توقيع/
      // شكل/حفظ) فيسقط للـcatch أدناه: فشل مغلق، لا خيط قديم صامت.
      const est = await tryEstablishX3DH(conv);
      if (est) {
        mine = est.state;
        state.x3dhPending[conv.id] = est.header;
        state.x3dhVerifyFailed = null;
      } else if (state.x3dhVerifyFailed === conv.id) {
        // تدقيق التقرير الخارجي (P1): فشل تحقق أمني — لا رجوع صامت. المسار الثابت
        // يعمل بحاجز مرئي مستمر (نفس نمط sealEnvelope)، والمحاولة القادمة عند فتح
        // المحادثة تجري التحقق من جديد.
        state.x3dhVerifyFailed = null;
        showSecWarn("تنبيه أمني: فشل التحقق من حزمة الطرف (توقيع SPK أو شكل المفتاح) — الجلسة تعمل بالمسار الثابت الأقل حماية. حدّث الصفحة لإعادة التحقق.");
        const sk = await ratchetSKFor(conv);
        mine = await YijRatchet.initInitiator(sk, conv.peerPublicKey);
      } else {
        const sk = await ratchetSKFor(conv);
        mine = await YijRatchet.initInitiator(sk, conv.peerPublicKey);
      }
      await YijRatchet.saveState(conv.id, myThreadId(), mine);
    }
    await YijRatchet.trimThreads(conv.id, [myThreadId()]);
    return true;
  } catch (e) {
    // P0 مراجعة 2026-12: فشل التأسيس ليس «لا دعم» — علم يمنع الإرسال عبر sealEnvelope
    // بدل الخفض الصامت إلى تشفير الهوية الثابت. إعادة فتح المحادثة تعيد المحاولة.
    const reason = String((e && e.message) || "establishment failed");
    state.ratchetEstablishFailed = state.ratchetEstablishFailed || {};
    state.ratchetEstablishFailed[conv.id] = reason;
    console.error("ratchet establishment failed; send blocked:", reason);
    try {
      showSecWarn("تعذّر تأسيس التشفير الآمن لهذه المحادثة. لن تُرسل الرسائل حتى إعادة الفتح بنجاح. التفصيل: " + reason);
      self.dispatchEvent(new CustomEvent("yijeeb:x3dh-establishment-failed", { detail: { convId: conv.id, reason } }));
    } catch { /* التنبيه لا يغيّر قرار منع الإرسال */ }
    return false;
  }
}

async function sealRatchet(conv, obj) {
  // W4-م1 (tab-lock): تقدّم الرتشة عند الإرسال حصري لكل محادثة عبر تبويبات
  // المتصفح — فتح يجيب في تبويبين كان يمكن أن يتسابق على حفظ حالة السلسلة
  // وسجل المرسل. الوحدة دفاعية بحتة: غيابها = السلوك القديم حرفيًا.
  const sealCritical = async () => {
  const st = await YijRatchet.loadState(conv.id, myThreadId());
  if (!st || !YijRatchet.canSend(st)) return null;
  // obj هنا حاوية الحشو كسلسلة جاهزة — تُشفّر كما هي (بلا تغليف JSON إضافي)
  const wire = await YijRatchet.ratchetEncrypt(st, myThreadId(), obj, String(conv.id));
  await YijRatchet.saveState(conv.id, myThreadId(), st);
  // سجل المرسل: مفتاح هذه الرسالة محليًا فقط — لفك صدى رسالتك وتاريخك بعد التحديث.
  // لا يُرسل عبر الشبكة ولا يظهر في الحاوية المُرمّزة؛ الحد يمنع نمو المخزن بلا سقف.
  try {
    const k = `yijeeb-dr-mk:${conv.id}`;
    const log = (await YijPrekeys.storeGet(k)) || [];
    log.push({ t: wire.t, n: wire.rh.n, dh: wire.rh.dh, mk: wire.mk });
    while (log.length > 300) log.shift();
    await YijPrekeys.storeSet(k, log);
  } catch { /* سجل اختياري — فشله لا يمنع الإرسال */ }
  // الحاوية الخارجية: JSON{v:2,w} مُرمّز base64 (بلا mk أبدًا) — b64 على بايتات لا سلسلة
  // F5-ت9-ب: يُلحق حقل d (تغليفة mk لكل جهاز مستهدف) داخل الحاوية — يعيش داخل
  // النص المشفر فلا يراه الخادم، ويتجاهله العميل القديم (نافذة توافق كاملة).
  // ADR-006: رأس تأسيس X3DH يُرفق برسائل الخيط المؤسس — المستلم يتجاهله بعد التأسيس
  let containerObj = { v: 2, w: { t: wire.t, rh: wire.rh, ct: wire.ct, iv: wire.iv } };
  const hdr = state.x3dhPending && state.x3dhPending[conv.id];
  if (hdr) containerObj.x3dh = hdr;
  try {
    if (typeof YijFanout !== "undefined" && wire.mk) {
      const devKp = await ensureDeviceKeypair();
      const targets = await fanoutTargets(conv);
      if (devKp && targets.length) {
        const entries = [];
        for (const d of targets.slice(0, YijFanout.MAX_DEVICE_ENTRIES)) {
          try {
            // M3.3: الترقية التلقائية — الطرف بنشر PQ والحزمة متاحة = تغليفة هجينة dpqw1
            const wrapped = pqRolloutActive() && YijCrypto.pickWrapPath(d) === "dpqw1"
              ? await YijCrypto.wrapForDevicePQ(devKp.privateKey, devKp.publicKey, d.pk, d.pqk, wire.mk)
              : await YijCrypto.wrapForDevice(devKp.privateKey, devKp.publicKey, d.pk, wire.mk);
            const e = YijFanout.buildEntry(d, wrapped);
            if (e) entries.push(e);
          } catch { /* جهاز واحد فاشل لا يفسد البقية — يسقط كلاسيكيًا إن أمكن */ }
        }
        containerObj = YijFanout.attach(containerObj, entries);
      }
    }
  } catch { /* fanout تحسين — فشله لا يمنع الإرسال (المسار القديم يكفي) */ }
  const container = JSON.stringify(containerObj);
  return { ciphertext: YijCrypto.b64(new TextEncoder().encode(container)), iv: wire.iv };
  };
  if (typeof YijTabLock !== "undefined" && typeof YijTabLock.withConversationLock === "function") {
    return await YijTabLock.withConversationLock(String(conv.id), sealCritical);
  }
  return await sealCritical();
}

// F5-ت9-ب: أهداف التغليف — أجهزة الطرف الآخر (DM) + بقية أجهزتي (يفتح صدى رسايلي
// على أجهزتي الأخرى). مكيّشة لكل جلسة/محادثة؛ فشل الجلب يعني بلا d وإرسال
// بالمسار القديم (نافذة التوافق نفسها).
async function fanoutTargets(conv) {
  const targets = [];
  try {
    if (!state.ownDevKeys) {
      const { devices } = await api("/api/auth/devices");
      state.ownDevKeys = (devices || [])
        .filter((d) => !d.current && d.device_public_key)
        .map((d) => ({ id: d.id, pk: d.device_public_key, pqk: d.device_pq_key || null }));
    }
    targets.push(...(state.ownDevKeys || []));
  } catch { state.ownDevKeys = []; }
  if (conv && conv.type === "dm") {
    try {
      if (!state.peerDevKeys) state.peerDevKeys = {};
      if (!state.peerDevKeys[conv.id]) {
        const r = await api(`/api/conversations/${conv.id}/devices`).catch(() => null);
        state.peerDevKeys[conv.id] = r && Array.isArray(r.devices) ? r.devices : [];
      }
      targets.push(...(state.peerDevKeys[conv.id] || []));
    } catch { /* بلا أجهزة الطرف — المسار القديم */ }
  }
  return targets;
}

// فك رسالة أرسلتها أنت (صدى أو تاريخ) من سجل المرسل المحلي — لا يمس حالة الرتشة إطلاقًا
async function openOwnRatchet(m, wire) {
  const conv = state.activeConv;
  if (!conv || typeof YijRatchet === "undefined") return null;
  try {
    const k = `yijeeb-dr-mk:${conv.id}`;
    const log = (await YijPrekeys.storeGet(k)) || [];
    const hit = log.find((e) => e.t === wire.t && e.n === wire.rh.n && e.dh === wire.rh.dh);
    if (!hit) return null;
    const pt = await YijRatchet.decryptWithStoredMk(hit.mk, wire.ct, wire.iv, String(conv.id), wire.rh);
    return parseEnvPlaintext(pt);
  } catch (e) {
    console.warn("own ratchet decrypt failed:", e && e.message);
    return null;
  }
}

// سجل الاستلام المحلي: مفاتيح الرسائل المستلمة (مغطاة بسقف) — يسمح بإعادة فك
// التاريخ بعد التحديث دون إعادة استهلاك سلاسل الرتشة (إعادة تشغيل آمنة)
function recvLogKey(convId) { return `yijeeb-dr-rk:${convId}`; }
async function recvLogGet(convId) {
  return (await YijPrekeys.storeGet(recvLogKey(convId))) || [];
}
async function recvLogPush(convId, entry) {
  try {
    const log = await recvLogGet(convId);
    log.push(entry);
    while (log.length > 300) log.shift();
    await YijPrekeys.storeSet(recvLogKey(convId), log);
  } catch { /* سجل اختياري */ }
}

// F4-ت3: فك حاوية الحشو إن وُجدت — رسائل ما قبل F4 تُعاد كما هي (توافق تاريخي)
// ومعه توافق ترحيلي: رسائل أُرسلت بتغليف مزدوج (سلسلة داخل سلسلة) تُفك بالتكرار المحدود.
function parseEnvPlaintext(pt, depth = 0) {
  let out;
  if (YijCrypto.isPaddedContainer(pt)) out = JSON.parse(YijCrypto.unpadFromBucket(pt));
  else out = JSON.parse(pt);
  if (typeof out === "string" && depth < 4) return parseEnvPlaintext(out, depth + 1);
  return out;
}

async function openRatchet(m, wire, x3dhHeader) {
  const conv = state.activeConv;
  if (!conv || conv.type !== "dm" || !state.myKeys || typeof YijRatchet === "undefined") return null;
  if (m.conversationId != null && String(m.conversationId) !== String(conv.id)) return null;
  try {
    // W4-م1 (tab-lock): القسم الحرج للاستقبال (فك/تأسيس X3DH/حفظ الحالة/سجل الاستلام)
    // حصري لكل محادثة عبر التبويبات — نفس القفل المستخدم للإرسال فيتعارضان أمانًا.
    const openCritical = async () => {
    // إعادة تشغيل (تاريخ/تحديث): مفتاح مستلم سابقًا موجود في السجل → فك مباشر بلا مساس بالسلاسل
    const hit = (await recvLogGet(conv.id)).find((e) => e.t === wire.t && e.n === wire.rh.n && e.dh === wire.rh.dh);
    if (hit) {
      const pt = await YijRatchet.decryptWithStoredMk(hit.mk, wire.ct, wire.iv, String(conv.id), wire.rh);
      return parseEnvPlaintext(pt);
    }
    let st = await YijRatchet.loadState(conv.id, wire.t);
    if (!st) {
      // ADR-006: رأس تأسيس حاضر ⇒ مسار X3DH حصرًا — فشله لا يسقط صامتًا للمسار القديم
      // (رسالة برأس تأسيس لا يملك المستلم خصوصياتها تُعرض غير قابلة للفك)
      if (x3dhHeader) {
        st = await establishX3DHResponder(conv, x3dhHeader);
        if (!st) throw new Error("x3dh responder setup failed");
      } else {
        const sk = await ratchetSKFor(conv);
        st = await YijRatchet.initResponder(sk, state.myKeys);
      }
    }
    const out = {};
    const pt = await YijRatchet.ratchetDecrypt(st, wire.t, wire.rh, wire.ct, wire.iv, String(conv.id), out);
    try {
      await YijRatchet.saveState(conv.id, wire.t, st);
    } catch (e2) {
      // تدقيق التقرير الخارجي (P1): فشل حفظ الاستلام لا يُبتلع صامتاً — الشفرة
      // لا تعرض الرسالة بهذه الجولة، وصفّ الاستلام recvLog يُسجل المفتاح حتى
      // تعيد إعادة التحميل فكها من السجل دون عبث بأسلاس الرتشة على القرص.
      console.warn("ratchet recv save failed (بدون تقدّم دائم):", e2 && e2.message);
      throw e2;
    }
    if (out.mk) await recvLogPush(conv.id, { t: wire.t, n: wire.rh.n, dh: wire.rh.dh, mk: out.mk });
    return parseEnvPlaintext(pt);
    };
    if (typeof YijTabLock !== "undefined" && typeof YijTabLock.withConversationLock === "function") {
      return await YijTabLock.withConversationLock(String(conv.id), openCritical);
    }
    return await openCritical();
  } catch (e) {
    console.warn("ratchet decrypt failed:", e && e.message);
    return null;
  }
}

// WS-X: ربط الغلاف بسياقه — يمنع على الخادم إعادة إرسال رسالة قديمة أو نقلها
// بين محادثة/مرسل/إصدار مفتاح مختلف (تم يفك الغلاف فورًا عند العبث)
function legacyAad(m) {
  const conv = state.activeConv;
  if (!conv || !state.user) return null;
  // F4-ت4: رسالة موجّهة برمز معتم — AAD الهدية (snd غير متاح على الطريق أصلًا)
  if (m.tk || m.gift) {
    return "yijeeb-gw|conv:" + conv.id + "|kv:" + (m.keyVersion != null ? m.keyVersion : 1);
  }
  const parts = [
    "conv:" + conv.id,
    "snd:" + (m.senderId != null ? m.senderId : ""),
    "kv:" + (m.keyVersion != null ? m.keyVersion : 1),
    "t:" + (m.type || "text"),
  ];
  return "yijeeb-v2|" + parts.join("|");
}

async function sealEnvelope(obj, type = "text") {
  const conv = state.activeConv;
  // P0 مراجعة 2026-12: فشل تأسيس الرتشة (شبكة/توقيع/حفظ) ليس «لا دعم» —
  // منع الإرسال بدل الخفض الصامت إلى تشفير الهوية الثابت (نفس حاجز فشل الختم).
  if (conv && conv.type === "dm" && conv.peerPublicKey && state.ratchetEstablishFailed && state.ratchetEstablishFailed[conv.id]) {
    const reason = String(state.ratchetEstablishFailed[conv.id] || "");
    console.error("ratchet establishment failed; message blocked:", reason);
    try {
      showSecWarn("تعذّر تأسيس التشفير الآمن (فشل شبكة أو مفتاح موقّع غير سليم). لم تُرسل الرسالة. أعد فتح المحادثة وحاول مجددًا.");
      self.dispatchEvent(new CustomEvent("yijeeb:x3dh-establishment-failed", { detail: { convId: conv.id, reason } }));
    } catch { /* التنبيه لا يغيّر قرار منع الإرسال */ }
    throw new Error("x3dh establishment failed; refusing legacy fallback");
  }
  // F4-ت3/ت7: الحشو على النص الصريح قبل التشفير — دلو حسب النوع (نص 512B، وسائط 16K)
  const kindIdx = (obj && (obj.k === "voice" || obj.k === "file")) ? YijCrypto.PADDING_BUCKETS.length - 1 : 0;
  const padded = YijCrypto.padToBucket(JSON.stringify(obj), YijCrypto.PADDING_BUCKETS, kindIdx).container;
  if (state.ratchetReady && conv && conv.type === "dm") {
    try {
      const sealed = await sealRatchet(conv, padded);
      if (sealed) return sealed;
      throw new Error("ratchet unavailable; refusing legacy fallback");
    } catch (e) {
      // عند إعلان جاهزية الرتشة، أي فشل يعني إيقاف الإرسال؛ لا خفض صامتًا إلى تشفير الهوية الثابت.
      console.error("ratchet seal failed; message blocked:", e && e.message);
      try {
        showSecWarn("تعذّر حفظ أو تشفير حالة المحادثة الآمنة. لم تُرسل الرسالة. أعد فتح المحادثة وحاول مجددًا.");
        self.dispatchEvent(new CustomEvent("yijeeb:ratchet-send-blocked", { detail: { message: String((e && e.message) || "") } }));
      } catch { /* التنبيه لا يغيّر قرار منع الإرسال */ }
      throw e;
    }
  }
  // F4-ت4: محادثة برمز توجيه → مظروف الهدية: AAD بلا معرف المرسل ولا النوع
  const aad = conv && state.user
    ? (conv.token
      ? "yijeeb-gw|conv:" + conv.id + "|kv:" + (conv.type === "dm" ? 1 : (state.activeKeyVersion || 1))
      : "yijeeb-v2|conv:" + conv.id + "|snd:" + state.user.id + "|kv:" + (conv.type === "dm" ? 1 : (state.activeKeyVersion || 1)) + "|t:" + type)
    : null;
  return YijCrypto.encrypt(state.activeKey, padded, aad);
}
async function openEnvelope(m) {
  if (state.envCache.has(m.id)) return state.envCache.get(m.id);
  // درس المراجعة 2026-12-16: صفوف التاريخ REST تحمل key_version بالشُربة —
  // توحيدها هنا يربط AAD بإصدار الختم الفعلي بدل kv:1 الصامت
  if (m.keyVersion == null && m.key_version != null) m.keyVersion = m.key_version;
  try {
    const outer = JSON.parse(new TextDecoder().decode(YijCrypto.unb64(m.ciphertext)));
    if (outer && outer.v === 2 && outer.w && outer.w.rh) {
      // الذي كان سيخطو رتشة جهاز الطرف خطأً فيُفسد جلستها.
      const isMine = (m.senderId != null && state.user && m.senderId === state.user.id) || outer.w.t === myThreadId();
      // F5-ت9-ب: مسار الجهاز أولًا — تغليفة ECDH مستقلة لجهازي تفتح الرسالة
      // بلا مساس بسلاسل الرتشة (آمن تعدد الأجهزة: صدى رسايلي على أجهزتي
      // الأخرى ورسائل الطرف على كل أجهزته). الفشل يسقط للمسار القديم.
      if (typeof YijFanout !== "undefined" && typeof YijRatchet !== "undefined") {
        const entry = YijFanout.findEntry(outer, myThreadId());
        if (entry) {
          // devKp خارج try حتى يبقى مرجع التشخيص سليمًا في catch (كان ReferenceError عند أي فشل يطمس السبب)
          const devKp = await ensureDeviceKeypair().catch(() => null);
          try {
            const conv = state.activeConv;
            if (devKp && conv) {
              // M3.3: تغليفة هجينة dpqw1 — فك بمفتاح ML-KEM المحلي + ECDH الجهاز نفسه
              const mk = entry.f === "dpqw1"
                ? await YijCrypto.unwrapFromDevicePQ(entry, devKp.privateKey, (await getPQDeviceKeypair() || {}).pqSk, devKp.publicKey)
                : await YijCrypto.unwrapFromDevice(
                    { wrapped_key: entry.wk, iv: entry.iv, sender_public_key: entry.spk }, devKp.privateKey
                  );
              const pt = await YijRatchet.decryptWithStoredMk(mk, outer.w.ct, outer.w.iv, String(conv.id), outer.w.rh);
              const env = parseEnvPlaintext(pt);
              state.envCache.set(m.id, env);
              return env;
            }
          } catch (e) {
            // M3.3: التشخيص يفصل المسارين — الهجين (f=dpqw1) يحمل مرحلته (kc/sk/ecdh)
            console.warn("device-entry decrypt failed (f=" + entry.f + ", kc=" + (entry.kc ? entry.kc.length : "-") + ", spk=" + (entry.spk ? entry.spk.length + ":" + entry.spk.slice(0, 24) : "-") + ", mypk=" + (devKp ? devKp.publicKey.length + ":" + devKp.publicKey.slice(0, 24) : "-") + "), chain fallback:", e && (e.stack || e.message));
          }
        }
      }
      const env = isMine ? await openOwnRatchet(m, outer.w) : await openRatchet(m, outer.w, outer.x3dh);
      if (env) state.envCache.set(m.id, env);
      return env;
    }
  } catch { /* ليس شكل رتشة — مسار قديم */ }
  // درس المراجعة 2026-12-16 (مفاتيح المجموعات): مفتاح فك رسالة = مفتاح إصدارها،
  // لا المفتاح الحالي فحسب — رسائل ما قبل التدوير تُفك من كاش الإصدارات المحلي
  const decKey = await keyForMessage(state.activeConv, m.keyVersion != null ? m.keyVersion : 1);
  if (!decKey) return null;
  // WS-X: رسائل جديدة مربوطة بـ AAD — القديمة تُفك بلا AAD (توافق تاريخي)
  const aad = legacyAad(m);
  try {
    const env = parseEnvPlaintext(await YijCrypto.decrypt(decKey, m.ciphertext, m.iv, aad));
    state.envCache.set(m.id, env);
    return env;
  } catch {
    if (!aad) return null;
  }
  try {
    const env = parseEnvPlaintext(await YijCrypto.decrypt(decKey, m.ciphertext, m.iv));
    state.envCache.set(m.id, env);
    return env;
  } catch { return null; }
}

// ===== هوية الجهاز (WS-3.2 مزامنة الأجهزة) =====
// معرّف ثابت لكل متصفح يُستخدم لتسجيل الجهاز وإدارته (عرض/فصل) في لوحة الأمان.
function ensureDeviceId() {
  let d = localStorage.getItem("yijeeb_device");
  if (!d) {
    d = (crypto.randomUUID ? crypto.randomUUID() : "d" + Date.now().toString(36) + Math.random().toString(36).slice(2, 10)).replace(/[^A-Za-z0-9_-]/g, "");
    localStorage.setItem("yijeeb_device", d);
  }
  return d;
}
function deviceLabel() {
  const ua = navigator.userAgent || "";
  const browser = /Edg\//.test(ua) ? "Edge" : /OPR\//.test(ua) ? "Opera" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "";
  const os = /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Windows/.test(ua) ? "Windows" : /Mac OS/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return [browser, os].filter(Boolean).join(" · ") || "Web";
}
// WS-3.2b: زوج مفاتيح للجهاز نفسه — مستقل عن هوية الحساب، يبقى محليًا في
// IndexedDB ولا يغادر المتصفح. مفتاحه العام يسجّل لدى الخادم ليُستخدم مقام
// تغليف مفاتيح الحساب بين أجهزة المالك (النقل من جهاز إلى جهاز).
// M3.3: هوية ML-KEM-768 للجهاز — تولد محليًا مرة، تخزن على الجهاز فقط،
// وينشر مفتاحها العام للخادم مرة واحدة في عمر الجهاز (علم محلي — لا
// إعادة نشر عند كل تحميل ولا عند كل رسالة، فميزانية المعدل سليمة).
// M3.3 — بوابة التفعيل (نمط M1.3/ADR-003): طبقات الخادم والتشفير والسياسة
// مكتملة ومختبرة (615 اختبارًا)، وتفعيل مسار العميل (نشر الهوية + تغليفات
// dpqw1) خلف علم صريح YijPQ_ROLLOUT=true — معطل افتراضيًا حتى تدفق E2E
// مخصص متعدد السياقات (سياق متصفح واحد لا يستطيع التحقق من تعدد الحسابات).
function pqRolloutActive() {
  return typeof window !== "undefined" && window.YijPQ_ROLLOUT === true;
}
function pqRolloutEnter() {
  if (!pqRolloutActive()) return;
  ensurePQDeviceKeypair().catch(() => { /* اختياري */ });
}
let pqKpCache = null;
async function getPQDeviceKeypair() {
  // قراءة محلية بحتة — مستخدمة في فك التغليفات (بلا أي نداء شبكي)
  if (pqKpCache) return pqKpCache;
  if (!YijCrypto.pqDeviceAvailable()) return null;
  try {
    // W3 (CR-008 + مراجعة Gemini): مفتاح PQ لكل حساب على حدة في IndexedDB —
    // كان مفتاحًا واحدًا في localStorage مشتركًا بين كل حسابات الجهاز، وأي XSS
    // يسرق المفتاح الخاص ML-KEM بقراءة واحدة. ترحيل أحادي من القديم المشترك.
    const key = "dpq:" + (state.user ? state.user.id : "anon");
    let kp = await idbGet(key).catch(() => null);
    if (!kp || typeof kp.pqPub !== "string" || typeof kp.pqSk !== "string") {
      try { kp = JSON.parse(localStorage.getItem("yijeeb_dpq") || "null"); } catch { kp = null; }
      if (kp && (typeof kp.pqPub !== "string" || typeof kp.pqSk !== "string")) kp = null;
    }
    if (!kp) {
      kp = YijCrypto.generatePQDeviceKeypair();
      localStorage.removeItem("yijeeb_dpq_pub"); // هوية جديدة — إعادة النشر مرة
    }
    await idbPut(key, kp).catch(() => {});
    localStorage.removeItem("yijeeb_dpq"); // القديم المشترك يُمسح دائمًا
    pqKpCache = kp;
    return kp;
  } catch { return null; }
}
async function ensurePQDeviceKeypair() {
  const kp = await getPQDeviceKeypair();
  if (!kp) return null;
  try {
    // النشر مشروط بحالة الصف الخادمي نفسها: أجهزتي تحمل المفتاح = لا POST
    // (العلم المحلي وحده غير كافٍ — الحسابات تتعدد على نفس متصفح الجهاز)
    const mine = (await api("/api/auth/devices").catch(() => null));
    const row = mine && (mine.devices || []).find((d) => d.current);
    if (row && row.device_pq_key) return kp;
    const r = await api("/api/auth/devices/pq-key", { method: "POST", body: JSON.stringify({ pqKey: kp.pqPub }) }).catch(() => null);
    if (r && r.ok) localStorage.setItem("yijeeb_dpq_pub", "1");
  } catch { /* النشر اختياري — لا يمنع شيئًا */ }
  return kp;
}
async function ensureDeviceKeypair() {
  let kp = null;
  try { kp = await idbGet("deviceKeypair"); } catch { /* */ }
  if (!kp || !kp.publicKey || !kp.privateKey) {
    try { kp = await YijCrypto.genKeypair(); await idbPut("deviceKeypair", kp); }
    catch { return null; }
  }
  return kp;
}
async function devicePayload() {
  const kp = await ensureDeviceKeypair();
  return { id: ensureDeviceId(), name: deviceLabel(), platform: (navigator.platform || "").slice(0, 40), public_key: kp ? kp.publicKey : null };
}

// WS-3.2b (المرسل): يغلّف مفاتيح الحساب إلى كل جهاز آخر مسجّل للمالك.
// الحمولة معتمة للمخدم: ECDH(جهاز المرسل، جهاز المستقبل) + AES-GCM.
async function syncDeviceKeys() {
  if (!state.myKeys || state.keyWrapSynced) return;
  try {
    const devKp = await ensureDeviceKeypair();
    if (!devKp) return;
    const { devices } = await api("/api/auth/devices");
    const targets = (devices || []).filter((d) => !d.current && d.device_public_key);
    for (const d of targets) {
      // M3.3: ترقية تلقائية لتغليفات النقل — الطرف بنشر PQ = الهجينة، وإلا الكلاسيكية
      const payload = (pqRolloutActive() && d.device_pq_key && YijCrypto.pqDeviceAvailable())
        ? await YijCrypto.wrapForDevicePQ(devKp.privateKey, devKp.publicKey, d.device_public_key, d.device_pq_key, JSON.stringify(state.myKeys))
        : await YijCrypto.wrapForDevice(devKp.privateKey, devKp.publicKey, d.device_public_key, JSON.stringify(state.myKeys));
      await api("/api/auth/devices/key-wrap", { method: "POST", body: JSON.stringify({ deviceId: d.id, fromDeviceId: ensureDeviceId(), payload }) });
    }
    if (targets.length) state.keyWrapSynced = true;
  } catch { /* النقل ليس شرطًا للعمل — رمز الاستعادة يبقى المسار الاحتياطي */ }
}

// WS-3.2b (المستقبل): يفكّ مفاتيح الحساب المغلّفة لهذا الجهاز — بدل مطالبة
// رمز الاستعادة. يُرفض أي شيء لا يطابق المفتاح العام للهوية على الخادم.
async function tryDeviceKeyTransfer(serverPk) {
  if (!serverPk) return false;
  try {
    const devKp = await ensureDeviceKeypair();
    if (!devKp) return false;
    const r = await api("/api/auth/devices/key-wrap", { method: "GET" }).catch(() => null);
    if (!r || !r.payload) return false;
    // M3.3: التغليفة قد تكون هجينة (dpqw1) أو كلاسيكية — فك كلٌّ بمساره،
    // والفشل يسقط لرمز الاستعادة كالمعتاد (نافذة التوافق نفسها)
    const keys = JSON.parse(
      r.payload.f === "dpqw1"
        ? await YijCrypto.unwrapFromDevicePQ(r.payload, devKp.privateKey, (await getPQDeviceKeypair() || {}).pqSk, devKp.publicKey)
        : await YijCrypto.unwrapFromDevice(r.payload, devKp.privateKey)
    );
    if (!keys || typeof keys.publicKey !== "string" || typeof keys.privateKey !== "string") return false;
    if (keys.publicKey !== serverPk) return false; // مفاتيح لا تطابق هوية الخادم = رفض
    state.myKeys = keys;
    await storeKeypair(keys);
    state.keyTransferDone = true;
    return true;
  } catch { return false; }
}

// ===== AUTH =====
document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    state.mode = tab.dataset.mode;
    document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x === tab));
    $("auth-submit").textContent = state.mode === "login" ? t("login") : t("register");
    $("password").autocomplete = state.mode === "login" ? "current-password" : "new-password";
    $("auth-error").textContent = "";
  });
});
state.mode = "login";

$("auth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("auth-error").textContent = "";
  $("auth-submit").disabled = true;
  state.locale = $("locale").value;
  localStorage.setItem("yijeeb_locale", state.locale);
  applyI18n(state.locale);
  try {
    // إصلاح حرج: كان المفتاح يُولَّد ويُستبدل محليًا عند كل دخول قبل التحقق من كلمة المرور —
    // فيفقد المستخدم العائد مفتاحه الخاص (المطابق للمفتاح العام على الخادم) ولا يستطيع
    // فك رسائله القديمة ولا يستطيع الآخرون فك رسائله الجديدة. الآن: المفتاح يُولَّد للتسجيل فقط،
    // والدخول يحمّل المفتاح المحلي؛ إن غاب أو اختلف عن المفتاح العام للخادم يُطلب
    // الاستعادة برمز الاستعادة (أو تدوير المفتاح بكلمة المرور).
    const isRegister = state.mode === "register";
    let kp = null;
    if (isRegister) {
      // يُولَّد في الذاكرة فقط — لا يُكتب محليًا قبل نجاح التسجيل (حتى لا يُستبدل
      // مفتاح حساب آخر على المتصفح نفسه عند فشل الاسم المحجوز)
      kp = await YijCrypto.genKeypair();
    }
    const path = isRegister ? "/api/auth/register" : "/api/auth/login";
    const body = { username: $("username").value.trim(), password: $("password").value, device: await devicePayload() };
    if (isRegister) { body.publicKey = kp.publicKey; body.locale = state.locale; }
    let data = await api(path, { method: "POST", body: JSON.stringify(body) });
    // P0-2: إذا كانت 2FA مفعلة يُطلب رمز TOTP/استرداد قبل إصدار الجلسة
    if (data && data.totp_required) {
      const code = prompt(t("twoFaPrompt"));
      if (!code) throw new Error(t("twoFaRequired"));
      data = await api(path, { method: "POST", body: JSON.stringify({ ...body, code: String(code).trim() }) });
    }
    state.token = data.token;
    state.user = data.user;
    state.refresh = data.refresh || null; // YJ-11: زوج التحديث يُخزن مع الجلسة
    saveSessionToken(data.token);
    saveRefreshToken(data.refresh || null);
    if (isRegister) {
      state.myKeys = kp;
      await storeKeypair(kp);
      const code = YijCrypto.generateRecoveryCode();
      // نسخة مفاتيح الحساب الخادمية تبقى v1: الخادم يحفظ ciphertext/iv/salt/iterations
      // فقط (مقيد بالحساب user_id) — ربط AAD هنا يُسقط عند التخزين فيكسر الاستعادة.
      const backup = await YijCrypto.createKeyBackup(code, kp);
      await api("/api/auth/key-backup", { method: "POST", body: JSON.stringify(backup) });
      showRecoveryCode(code);
    } else {
      const local = await loadKeypair();
      const serverPk = data.user && data.user.public_key;
      if (!local || !serverPk || local.publicKey !== serverPk) {
        // WS-3.2b: جهاز بلا هوية محلية — جرّب أولًا النقل المشفّر من جهاز آخر
        // لنفس الحساب (لا مطالبة برمز الاستعادة إن نجح)
        const transferred = await tryDeviceKeyTransfer(serverPk);
        if (!transferred) {
          const restored = await promptRestore(serverPk);
          if (!restored || !state.myKeys || !serverPk || state.myKeys.publicKey !== serverPk) {
            clearSessionToken();
            state.token = null;
            throw new Error(t("restoreFail"));
          }
        }
      } else {
        state.myKeys = local;
      }
    }
    await enterApp();
  } catch (err) {
    $("auth-error").textContent = trError(err.message);
  } finally {
    $("auth-submit").disabled = false;
  }
});

function showRecoveryCode(code) {
  $("recovery-display").textContent = code;
  $("recovery-modal").classList.remove("hidden");
  modalOpened("recovery-modal");
  $("ack-recovery").checked = false;
  $("confirm-recovery").disabled = true;
  $("copy-recovery").onclick = () => {
    navigator.clipboard.writeText(code);
    $("copy-recovery").textContent = t("copied");
    setTimeout(() => ($("copy-recovery").textContent = t("copy")), 1500);
  };
  $("ack-recovery").onchange = (e) => ($("confirm-recovery").disabled = !e.target.checked);
  $("confirm-recovery").onclick = () => { $("recovery-modal").classList.add("hidden"); modalClosed("recovery-modal"); };
}

async function promptRestore(serverPublicKey) {
  const code = prompt(t("restoreQ"));
  if (code) {
    try {
      const backup = await api("/api/auth/key-backup");
      const keys = await YijCrypto.restoreFromBackup(code.trim(), backup);
      // إصلاح: التحقق من أن المفتاح المستعاد يطابق المفتاح العام على الخادم —
      // رمز صحيح لكن لمفتاح آخر كان سيدخل التطبيق بمفتاح لا يفك شيئًا
      if (serverPublicKey && keys.publicKey !== serverPublicKey) {
        alert(t("restoreFail"));
        return false;
      }
      state.myKeys = keys;
      await storeKeypair(keys);
      return true;
    } catch { alert(t("restoreFail")); return false; }
  }
  // إصلاح N-04 (مراجعة v2.0): توليد مفتاح جديد = تبديل هوية E2EE — يتطلب تأكيد
  // كلمة المرور على الخادم، ويرفع token_version فيُطلب إعادة الدخول بعد الدوران
  const pw = prompt(t("keyRotateConfirm"));
  if (!pw) return false;
  const kp = await YijCrypto.genKeypair();
  const r = await api("/api/auth/update-public-key", { method: "POST", body: JSON.stringify({ publicKey: kp.publicKey, oldPassword: pw }) }).catch(() => null);
  if (r && r.ok) {
    // لا نستبدل المفتاح المحلي إلا بعد نجاح تدوير المفتاح على الخادم
    state.myKeys = kp;
    await storeKeypair(kp);
    alert(t("passRelogin"));
    setTimeout(() => leaveApp(), 1200);
    return false; // سيُطلب تسجيل الدخول مجددًا بعد إبطال الجلسة
  }
  alert(t("restoreFail"));
  return false;
}

// ===== APP =====
async function enterApp() {
  $("auth").classList.add("hidden");
  $("chat").classList.remove("hidden");
  $("me").textContent = "@" + state.user.username;
  // F7-ت22: تهيئة مضيف التطبيقات المصغرة — الإرسال عبر مسار sealEnvelope الرسمي،
  // والهوية تُمرر للإطارات (selfAddr/selfName)، ومصادر postMessage تُتحقق بالتسجيل
  if (typeof YijWebXDC !== "undefined") {
    YijWebXDC.setIdentity(state.user.id, state.user.username);
    YijWebXDC.setEmit((env) => {
      env.f = state.user ? state.user.id : env.f;
      launchApp(env.a, env).catch(() => {});
    });
    // جولة 2026-12 (RV-ع16): مستمع واحد فقط — كان يُسجل من جديد كل دخول
    // فيتضاعف استدعاء handleMessage مع كل حدث بعد خروج ودخول دون إعادة تحميل
    if (!webxdcListenerAdded) {
      webxdcListenerAdded = true;
      window.addEventListener("message", (e) => YijWebXDC.handleMessage(e));
    }
  }
  if (!state.myKeys) state.myKeys = await loadKeypair();
  applyI18n(state.locale);
  showTab("chats"); // G-2: نافذة الدردشة هي الافتراضي عند كل دخول
  // YJ-11 (ADR-008): توكن وصول قصير — قبل أي اتصال WS تأكد أن الرمز حي لساعات قادمة
  await ensureFreshToken();
  connectSocket();
  // YJ-11: نبض التجديد الاستباقي — كل دقيقة فحص؛ البقاء أقل من 5 دقائق يُجدد بصمت
  // (يبقى توكن مصافحة الـWS ومسارات المرفقات الصريحة حية دائمًا)
  if (!tokenRefreshTimer) {
    tokenRefreshTimer = setInterval(() => { ensureFreshToken().catch(() => {}); }, 60 * 1000);
  }
  // YJ-11 (مراجعة 2026-12-17): المتصفحات تعلّق مؤقتات الخلفية على الهاتف — نبض الدقيقة
  // لا يكمن بعد تعليق طويل. عند العودة للواجهة نتجدد فورًا قبل أي رفع/تنزيل مرفق.
  if (!tokenVisibilityHookAdded) {
    tokenVisibilityHookAdded = true;
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && state.token) ensureFreshToken().catch(() => {});
    });
  }
  pqRolloutEnter();
  await loadConversations();
  // N2/N3/N4: سجل التاجر المحلي — يُحمّل بعد معرفة الهوية، والفحص الدوري للتذكير كل دقيقة
  mLedgerLoad();
  mCatalogLoad(); // N1: الكتالوج المحلي — نفس دورة السجل
  pinsLoad(); // N6: المثبتات المحلية
  reactLoad(); // N7: سجل التفاعلات المحلي
  trLoad(); gidxLoad(); // N8/N9: التفريغ والفهرس الموحد
  labelsLoad(); // N5: التسميات المشفرة على الجهاز
  bcLoad(); // N11: قوائم البث المشفرة على الجهاز
  if (!merchantTimerStarted) {
    merchantTimerStarted = true;
    merchantTimerHandle = setInterval(updateOrderRemindBar, 60 * 1000);
  }
  // WS-3.2b: بعد الدخول نغلّف مفاتيح الحساب لأي أجهزة جديدة سجّلت للمالك
  await syncDeviceKeys();
  // ADR-006: رفع مفاتيح مسبقة موقعة (SPK/OPK) — فاشل لا يعطل الدخول
  YijPrekeys.ensureSignedPreKeys().catch(() => {});
  await handleDeepLink().catch(() => {});
}

// F4-ت27: فتح محادثة من رابط مشارك مباشر /?c=<رمز التوجيه> — العضوية مفروضة بالرمز
async function handleDeepLink() {
  try {
    const q = new URLSearchParams(location.search);
    // F5-ت19: رابط غرفة دائمة /?r=<رمز> — طلب انضمام ينتظر موافقة المضيف
    const rtk = q.get("r");
    if (rtk) {
      history.replaceState(null, "", location.pathname);
      await joinRoomByToken(rtk);
      return;
    }
    const tk = q.get("c");
    if (!tk) return;
    const conv = state.convs.find((c) => c.token === tk);
    if (conv) await openConversation(conv);
    history.replaceState(null, "", location.pathname);
  } catch { /* رابط غير صالح — الدخول العادي */ }
}
// F5-ت19: الانضمام عبر رابط غرفة — طلب في قائمة انتظار المضيف؛ القبول يصل فورًا عبر room:joined
async function joinRoomByToken(tk) {
  try {
    const r = await api("/api/rooms/join/" + encodeURIComponent(tk), { method: "POST", body: JSON.stringify({}) });
    if (r.status === "member") {
      await loadConversations();
      const c = state.convs.find((x) => x.id === r.conversationId);
      if (c) await openConversation(c);
    } else if (r.status === "pending") {
      flashStatus(t("roomJoinSent"));
    }
  } catch { flashStatus(t("roomLinkBad")); }
}
// F4-ت27: نسخ رابط المحادثة للمشاركة
const copyLinkBtn = $("copy-link");
if (copyLinkBtn) copyLinkBtn.addEventListener("click", () => {
  const conv = state.activeConv;
  if (!conv || !conv.token) return;
  navigator.clipboard.writeText(location.origin + "/?c=" + conv.token);
  flashStatus(t("linkCopied"));
});

// F5-ت19: رابط الغرفة الدائمة — المضيف ينسخه ويشاركه؛ الانضمام يعتمد يدويًا من الانتظار
const roomLinkBtn = $("room-link-btn");
if (roomLinkBtn) roomLinkBtn.addEventListener("click", async () => {
  const conv = state.activeConv;
  if (!conv || conv.type === "dm") return;
  try {
    const r = await api(`/api/rooms/${conv.id}/link`, { method: "POST", body: JSON.stringify({}) });
    prompt(t("roomLinkShow"), location.origin + "/?r=" + r.token);
  } catch (e) { flashStatus(trError(e.message)); }
});
const roomRotateBtn = $("room-rotate-btn");
if (roomRotateBtn) roomRotateBtn.addEventListener("click", async () => {
  const conv = state.activeConv;
  if (!conv || conv.type === "dm") return;
  if (!confirm(t("roomRotateConfirm"))) return;
  try {
    const r = await api(`/api/rooms/${conv.id}/link/rotate`, { method: "POST", body: JSON.stringify({}) });
    prompt(t("roomLinkShow"), location.origin + "/?r=" + r.token);
  } catch (e) { flashStatus(trError(e.message)); }
});

// F5-ت19: لوحة طلبات الانضمام للمضيف — قبول/رفض لكل طلب
async function renderRoomRequests() {
  const box = $("room-reqs");
  const conv = state.activeConv;
  if (!box || !conv || conv.type === "dm" || conv.ownerId !== state.user.id) return;
  box.innerHTML = "";
  box.classList.add("hidden");
  try {
    const { requests } = await api(`/api/rooms/${conv.id}/requests`);
    if (!requests || !requests.length) return;
    box.classList.remove("hidden");
    box.appendChild(mkEl("p", "hint", t("roomReqsTitle")));
    for (const r of requests) {
      const row = mkEl("div", "session-row");
      const info = mkEl("div", "session-info");
      info.appendChild(mkEl("b", null, r.username || String(r.user_id)));
      info.appendChild(mkEl("small", null, new Date(r.created_at).toLocaleString(state.locale)));
      row.appendChild(info);
      const ok = mkEl("button", "ghost", t("roomApprove"));
      ok.onclick = () => decideRoomRequest(conv.id, r.id, "approve");
      const no = mkEl("button", "ghost danger", t("roomReject"));
      no.onclick = () => decideRoomRequest(conv.id, r.id, "reject");
      row.append(ok, no);
      box.appendChild(row);
    }
  } catch { /* المضيف فقط — الفشل صامت */ }
}
async function decideRoomRequest(convId, reqId, decision) {
  try {
    await api(`/api/rooms/${convId}/requests/${reqId}`, { method: "POST", body: JSON.stringify({ decision }) });
  } catch (e) { flashStatus(trError(e.message)); }
  renderRoomRequests();
}

async function leaveApp() {
  // W3: الخروج يُبطل الجلسة خادميًا فعليًا (مصادقة عائلة التحديث + الكوكي) —
  // كانت تبقى حية حتى انتهاء صلاحيتها ورمز مسروق قبل الخروج يبقى صالحًا بعده
  try {
    await fetch("/api/auth/logout", {
      method: "POST",
      keepalive: true,
      headers: { "Content-Type": "application/json", ...(state.token ? { Authorization: "Bearer " + state.token } : {}) },
      body: "{}",
    });
  } catch { /* أفضل جهد — الرموز تُمحى محليًا على كل حال */ }
  endCall(false);
  if (merchantTimerHandle) { clearInterval(merchantTimerHandle); merchantTimerHandle = null; merchantTimerStarted = false; }
  if (tokenRefreshTimer) { clearInterval(tokenRefreshTimer); tokenRefreshTimer = null; } // YJ-11
  if (state.socket) state.socket.disconnect();
  state.socket = null; state.token = null; state.user = null;
  state.refresh = null; // YJ-11: الخروج يمحو الزوج كاملًا
  state.envCache.clear(); state.online.clear();
  // KWAEN-4 (FE-013): مسح الحالة المتطايرة — كانت أسماء المحادثات والأعضاء والسجلات
  // التجارية وعبارة قفل الهوية تبقى في ذاكرة التبويب بعد الخروج (دخول حساب آخر بنفس التبويب)
  state.convs = []; state.activeConv = null; state.activeKey = null; state.activeKeyVersion = null;
  state.membersMap = {}; state.pins = state.pins || {}; state.labels = state.labels || [];
  mLedger = {}; mCatalog = {}; gidx = {}; reactStore = {};
  identityLockPass = null;
  // CR-007 (W5.2): ذاكرة mk المتطايرة تُفرَّغ عند الخروج — لا مفاتيح رسائل
  // تبقى في RAM التبويب لدخول حساب آخر (مكمل لمسح الحالة المتطايرة أعلاه)
  if (window.YijPrekeys && typeof YijPrekeys.clearSessionMk === "function") YijPrekeys.clearSessionMk();
  state.keyWrapSynced = false; state.keyTransferDone = false;
  clearSessionToken();
  clearRefreshToken();
  $("messages").innerHTML = "";
  $("chat").classList.add("hidden");
  $("auth").classList.remove("hidden");
}

/* ================== P0-1: رقم الأمان + QR ================== */
let safetyStream = null, safetyTimer = null;
function stopSafetyScan() {
  clearInterval(safetyTimer); safetyTimer = null;
  if (safetyStream) { try { safetyStream.getTracks().forEach((tr) => tr.stop()); } catch {} safetyStream = null; }
  const v = $("safety-video");
  if (v) { try { v.srcObject = null; } catch {} v.classList.add("hidden"); }
}
async function openSafety() {
  const conv = state.activeConv;
  if (!conv || conv.type !== "dm" || !conv.peerPublicKey || !state.myKeys) return alert(t("keyNotReady"));
  const num = await YijCrypto.safetyNumber(state.myKeys.publicKey, conv.peerPublicKey);
  $("safety-number").textContent = YijUtil.formatSafety(num);
  // التقنية 3: تمثيل بشري بنفس البصمة — 5 كلمات عربية يقارنها الطرفان بصريًا (YJ-08: 40 بت)
  try {
    const words = await YijCrypto.safetyWords(state.myKeys.publicKey, conv.peerPublicKey);
    const wEl = $("safety-words");
    if (wEl) wEl.textContent = words.join(" · ");
  } catch { /* القائمة غير متاحة — يبقى الرقم والـ QR */ }
  $("safety-peer").textContent = t("safetyPeer") + ": " + convTitle(conv);
  $("safety-qr").src = qrDataUrl(state.myKeys.publicKey, 200);
  $("safety-result").textContent = "";
  $("safety-manual").value = "";
  $("safety-video").classList.add("hidden");
  updateSafetyState(); // ن10: حالة التوثيق الحالية تظهر مع فتح البطاقة
  $("safety-modal").classList.remove("hidden");
  modalOpened("safety-modal");
}
function closeSafety() { stopSafetyScan(); $("safety-modal").classList.add("hidden"); modalClosed("safety-modal"); }
async function verifyPeerKey(key) {
  if (!state.activeConv || !state.myKeys || !key) return;
  const num = await YijCrypto.safetyNumber(state.myKeys.publicKey, String(key).trim());
  const expected = await YijCrypto.safetyNumber(state.myKeys.publicKey, state.activeConv.peerPublicKey);
  const match = num === expected;
  // ن10: المطابقة (بالمسح أو اللصق) توثّق المفتاح لهذه المحادثة محليًا
  if (match) markVerified(state.activeConv.id, state.activeConv.peerPublicKey);
  $("safety-result").textContent = (match ? t("safetyMatchVerified") : t("safetyMismatch")) + "\n" + YijUtil.formatSafety(num);
  updateSafetyState();
}
async function scanSafetyQr() {
  if (!("BarcodeDetector" in window)) { $("safety-result").textContent = t("qrUnsupported"); return; }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
    safetyStream = stream;
    const video = $("safety-video");
    video.srcObject = stream; video.classList.remove("hidden");
    await video.play();
    const detector = new BarcodeDetector({ formats: ["qr_code"] });
    const started = Date.now();
    $("safety-result").textContent = t("safetyScanning");
    safetyTimer = setInterval(async () => {
      if (Date.now() - started > 20000) { stopSafetyScan(); $("safety-result").textContent = t("safetyScanFail"); return; }
      try {
        const codes = await detector.detect(video);
        if (codes && codes.length) { stopSafetyScan(); verifyPeerKey(codes[0].rawValue); }
      } catch { /* لم يكتشف بعد */ }
    }, 400);
  } catch { stopSafetyScan(); $("safety-result").textContent = t("safetyScanFail"); }
}

/* ===== N10: توثيق مفتاح الطرف — بطاقة QR + رقم أمان + قرار موثق محليًا =====
   المطابقة (بالمسح أو المقارنة البصرية) قرار إنساني — يُحفظ على الجهاز فقط:
   yijeeb_verified_<userId> = { convId: {pk, ts} } — مربوط بالمفتاح نفسه فإذا
   استُبدل مفتاح الطرف سقط التوثيق تلقائيًا (TOFU صريح). لا يغادر الجهاز أبدًا. */
function verifiedKeyOf() { return "yijeeb_verified_" + (state.user ? state.user.id : "x"); }
let verifiedMap = null;
function verifiedLoad() {
  if (verifiedMap) return verifiedMap;
  try { verifiedMap = JSON.parse(localStorage.getItem(verifiedKeyOf()) || "{}"); } catch { verifiedMap = {}; }
  if (!verifiedMap || typeof verifiedMap !== "object" || Array.isArray(verifiedMap)) verifiedMap = {};
  return verifiedMap;
}
function markVerified(convId, peerPublicKey) {
  const m = verifiedLoad();
  m[String(convId)] = { pk: String(peerPublicKey), ts: Date.now() };
  try { localStorage.setItem(verifiedKeyOf(), JSON.stringify(m)); } catch { /* اختياري */ }
}
function isVerified(convId) {
  const m = verifiedLoad();
  const e = m[String(convId)];
  const conv = state.activeConv;
  return !!(e && conv && String(conv.id) === String(convId) && e.pk === conv.peerPublicKey);
}
function trustPeerKey() {
  const conv = state.activeConv;
  if (!conv || !conv.peerPublicKey) return;
  markVerified(conv.id, conv.peerPublicKey);
  updateSafetyState();
  $("safety-result").textContent = t("safetyTrusted");
}
function updateSafetyState() {
  const el = $("safety-state");
  if (el && state.activeConv) el.textContent = t(isVerified(state.activeConv.id) ? "safetyStateOk" : "safetyStateNo");
}
$("safety-trust").addEventListener("click", trustPeerKey);

/* ================== P0-2: 2FA + الجلسات · WS-3.2: الأجهزة ================== */
async function loadSecurityPanel() {
  const dev = $("devices-box"), box = $("twofa-box"), sess = $("sessions-box");
  if (!box || !sess) return;
  if (dev) dev.innerHTML = "";
  box.innerHTML = ""; sess.innerHTML = "";
  try {
    const me = await api("/api/auth/me");
    if (me.user) state.user = me.user;
    if (state.user.totp_enabled) render2faEnabled(box); else render2faDisabled(box);
  } catch (e) { box.appendChild(mkEl("p", "hint", t("connErr"))); }
  try {
    const { sessions } = await api("/api/auth/sessions");
    renderSessions(sess, sessions || []);
  } catch (e) { sess.appendChild(mkEl("p", "hint", t("connErr"))); }
  try {
    const { devices } = await api("/api/auth/devices");
    renderDevices(dev, devices || []);
    // WS-3.2b: فتح اللوحة فرصة لإعادة المزامنة (جهاز جديد ربما سجّل بعد آخر مزامنة)
    state.keyWrapSynced = false;
    syncDeviceKeys();
    // F5-ت24: سجل أحداث الأجهزة — زر إظهار/إخفاء، الأحداث تشغيلية بلا محتوى رسائل
    if (dev && !dev.querySelector(".dev-events-toggle")) {
      const tgl = mkEl("button", "ghost dev-events-toggle", t("devEventsShow"));
      const list = mkEl("div", "dev-events hidden");
      tgl.onclick = async () => {
        const show = list.classList.contains("hidden");
        tgl.textContent = t(show ? "devEventsHide" : "devEventsShow");
        list.classList.toggle("hidden", !show);
        if (show && !list.childElementCount) {
          list.appendChild(mkEl("p", "hint", t("devEventsTitle")));
          try {
            const { events } = await api("/api/auth/devices/events");
            const map = { registered: "evRegistered", login: "evLogin", revoked: "evRevoked" };
            for (const ev of (events || []).slice(0, 50)) {
              const row = mkEl("div", "session-row");
              const info = mkEl("div", "session-info");
              info.appendChild(mkEl("b", null, t(map[ev.event] || ev.event)));
              info.appendChild(mkEl("small", null, [ev.device_name, new Date(ev.at).toLocaleString(state.locale)].filter(Boolean).join(" · ")));
              row.appendChild(info);
              list.appendChild(row);
            }
          } catch { list.appendChild(mkEl("p", "hint", t("connErr"))); }
        }
      };
      dev.appendChild(tgl);
      dev.appendChild(list);
    }
  } catch (e) { if (dev) dev.appendChild(mkEl("p", "hint", t("connErr"))); }
}

function renderDevices(box, devices) {
  if (!box) return;
  box.innerHTML = "";
  box.appendChild(mkEl("p", "hint", t("devicesTitle")));
  box.appendChild(mkEl("p", "hint", t("devicesKeyHint")));
  if (state.keyTransferDone) box.appendChild(mkEl("p", "hint", t("keyTransferDone")));
  if (!devices.length) { box.appendChild(mkEl("p", "hint", t("noDevices"))); return; }
  for (const d of devices) {
    const row = mkEl("div", "session-row");
    const info = mkEl("div", "session-info");
    info.appendChild(mkEl("b", null, d.name || t("sessionUnknown")));
    const meta = [d.platform, new Date(d.last_seen_at).toLocaleString(state.locale)].filter(Boolean).join(" · ");
    info.appendChild(mkEl("small", null, meta));
    // جهاز سُجّل بإصدار أقدم بلا مفتاح جهاز — لا يمكن نقل المفاتيح إليه قبل إعادة دخول
    if (!d.current && !d.device_public_key) info.appendChild(mkEl("small", null, t("deviceNeedsRelogin")));
    row.appendChild(info);
    if (d.current) {
      row.appendChild(mkEl("span", "session-badge", t("deviceCurrent")));
    } else {
      const b = mkEl("button", "ghost", t("deviceRevoke"));
      b.onclick = async () => {
        try {
          const r = await api("/api/auth/devices/" + encodeURIComponent(d.id), { method: "DELETE" });
          if (r && r.relogin) leaveApp(); else loadSecurityPanel();
        } catch (err) { box.appendChild(mkEl("p", "hint", trError(err.message))); }
      };
      row.appendChild(b);
    }
    box.appendChild(row);
  }
}
function render2faDisabled(box) {
  box.appendChild(mkEl("p", "hint", t("twoFaDisabled")));
  const b = mkEl("button", "primary", t("twoFaEnable"));
  b.onclick = setup2fa;
  box.appendChild(b);
}
function render2faEnabled(box) {
  box.appendChild(mkEl("p", "hint", t("twoFaEnabled")));
  const form = document.createElement("form");
  form.className = "twofa-form";
  const pass = mkEl("input"); pass.type = "password"; pass.placeholder = t("password"); pass.autocomplete = "current-password";
  const code = mkEl("input"); code.placeholder = t("twoFaCode"); code.autocomplete = "one-time-code";
  const btn = mkEl("button", "primary", t("twoFaDisable"));
  form.append(pass, code, btn);
  form.onsubmit = async (e) => {
    e.preventDefault();
    try {
      const r = await api("/api/auth/2fa/disable", { method: "POST", body: JSON.stringify({ password: pass.value, code: code.value.trim() }) });
      if (r && r.ok) { box.appendChild(mkEl("p", "hint", t("twoFaDisabled"))); setTimeout(leaveApp, 1200); }
    } catch (err) { box.appendChild(mkEl("p", "hint", trError(err.message))); }
  };
  box.appendChild(form);
}
async function setup2fa() {
  const box = $("twofa-box");
  try {
    // v4-ع2: التفعيل يتطلب تأكيد كلمة المرور خادميًا — رمز وصول مسروق لا يقفل الحساب
    // خلف TOTP يملكه المهاجم. نمط نموذج التعطيل ذاته: حقل كلمة مرور ثم المتابعة.
    box.innerHTML = "";
    const pass = mkEl("input"); pass.type = "password"; pass.placeholder = t("password"); pass.autocomplete = "current-password";
    const cont = mkEl("button", "primary", t("twoFaEnable"));
    cont.type = "button"; // v4-ع2: داخل form — النوع الافتراضي submit كان يعيد تحميل الصفحة
    const form = document.createElement("form");
    form.className = "twofa-form";
    form.append(pass, cont);
    box.appendChild(form);
    cont.onclick = async () => {
      try {
        const r = await api("/api/auth/2fa/setup", { method: "POST", body: JSON.stringify({ password: pass.value }) });
        box.innerHTML = "";
        box.appendChild(mkEl("p", "hint", t("twoFaSecret")));
        box.appendChild(mkEl("div", "recovery-codes", r.secret));
        const img = mkEl("img"); img.className = "twofa-qr"; img.src = qrDataUrl(r.otpauth_url, 180); box.appendChild(img);
        const input = mkEl("input"); input.placeholder = t("twoFaCode"); input.autocomplete = "one-time-code";
        const btn = mkEl("button", "primary", t("twoFaVerify"));
        box.append(input, btn);
        btn.onclick = async () => {
          try {
            const v = await api("/api/auth/2fa/verify", { method: "POST", body: JSON.stringify({ code: input.value.trim() }) });
            if (v && v.ok) showRecoveryCodes(box, v.recovery_codes || []);
          } catch (err) { box.appendChild(mkEl("p", "hint", trError(err.message))); }
        };
      } catch (err) { box.appendChild(mkEl("p", "hint", trError(err.message))); }
    };
  } catch (e) { box.appendChild(mkEl("p", "hint", trError(e.message))); }
}
function showRecoveryCodes(box, codes) {
  box.innerHTML = "";
  box.appendChild(mkEl("p", "hint", t("twoFaRecoveryNote")));
  const list = mkEl("div", "recovery-codes");
  for (const c of codes) list.appendChild(mkEl("div", "recovery-line", c));
  box.appendChild(list);
  const copy = mkEl("button", "ghost", t("copy"));
  copy.onclick = () => { navigator.clipboard.writeText(codes.join("\n")); copy.textContent = t("copied"); };
  box.appendChild(copy);
  const relogin = mkEl("button", "primary", t("twoFaRelogin"));
  relogin.onclick = () => leaveApp();
  box.appendChild(relogin);
}
function renderSessions(box, sessions) {
  box.appendChild(mkEl("p", "hint", t("sessionsTitle")));
  if (!sessions.length) { box.appendChild(mkEl("p", "hint", t("noSessions"))); return; }
  for (const s of sessions) {
    const row = mkEl("div", "session-row");
    const info = mkEl("div", "session-info");
    info.appendChild(mkEl("b", null, s.current ? t("sessionCurrent") : (s.device_name || s.user_agent || t("sessionUnknown"))));
    info.appendChild(mkEl("small", null, new Date(s.created_at).toLocaleString(state.locale) + (s.ip ? " · " + s.ip : "")));
    row.appendChild(info);
    if (!s.current) {
      const b = mkEl("button", "ghost", t("sessionRevoke"));
      b.onclick = async () => {
        try {
          const r = await api("/api/auth/sessions/" + s.id, { method: "DELETE" });
          if (r && r.relogin) leaveApp(); else loadSecurityPanel();
        } catch (err) { box.appendChild(mkEl("p", "hint", trError(err.message))); }
      };
      row.appendChild(b);
    } else {
      row.appendChild(mkEl("span", "session-badge", t("sessionThis")));
    }
    box.appendChild(row);
  }
}

// ===== SOCKET =====
function connectSocket() {
  if (state.socket) state.socket.disconnect();
  state.socket = io({
    auth: { token: state.token },
    // F4-ت5: تراجع مضاعف مع عشوائية (jitter) — لا عاصفة اتصال عند انقطاع الشبكة
    reconnectionDelay: 1000,
    reconnectionDelayMax: 15000,
    randomizationFactor: 0.5,
  });

  state.socket.on("connect", async () => {
    $("status").textContent = t("connected");
    window.__ready.socket = true;
    // ت9-ج: إعادة الانضمام لغرفة المحادثة النشطة — الاتصال الجديد يبدأ بلا غرف
    // خادمية، وبغيرها تضيع الرسائل الحية بعد كل إعادة اتصال حتى إعادة فتح
    // المحادثة يدويًا (الفقرة الثانية من الإصلاح إلى جانب الباكفيل التزايدي)
    if (state.activeConv) state.socket.emit("join", { conversationId: state.activeConv.id });
    // F4-ت5: عند العودة — إعادة إرسال غير المؤكد ثم جلب ما فات خلال الانقطاع
    flushOutbox().catch(() => {});
    refreshMissed().catch(() => {});
  });
  state.socket.on("connect_error", async (err) => {
    if (err.message === "unauthorized") {
      // YJ-11 (ADR-008): انتهاء توكن الوصول على مصافحة WS ليس نهاية الجلسة —
      // مع رمز تحديث حي يُجدد ويُعاد الاتصال بدل خروج زائف (التبويب المعلّق
      // يعود بعد أطول من 15 دقيقة لكن جلسته حية)
      if (state.refresh && (await refreshAccessToken()) === "ok") {
        if (state.socket) state.socket.connect();
        return;
      }
      leaveApp();
    }
    else $("status").textContent = t("connErr");
  });
  state.socket.on("disconnect", () => { $("status").textContent = t("disconnected"); window.__ready.socket = false; });

  state.socket.on("presence:init", (ids) => { state.online = new Set(ids); updateDmStatus(); });
  state.socket.on("presence", ({ userId, online }) => {
    if (online) state.online.add(userId); else state.online.delete(userId);
    updateDmStatus();
  });

  state.socket.on("message", async (msg) => {
    // F4-ت4: الوارد الموجّه برمز معتم — المحادثة تُحل برمزها لا بمعرفها
    const conv = resolveIncomingConv(msg);
    if (!conv) return;
    msg._convId = conv.id;
    msg.keyVersion = msg.key_version != null ? msg.key_version : msg.keyVersion;
    if (msg.mine) msg.senderId = state.user.id;
    updateConvBump(msg, conv);
    if (!state.activeConv || conv.id !== state.activeConv.id) return;
    const env = await openEnvelope(msg);
    // درس المراجعة 2026-12-16 (انتحال المرسل): env.f من الحمولة يمكن تزييفه —
    // الهوية المُصادقة من الخادم (msg.senderId) هي المرجع؛ المخالف يُرفض ولا يُعرض.
    if (env && env.f != null && msg.senderId != null && String(env.f) !== String(msg.senderId)) {
      console.warn("spoofed sender rejected:", { wire: msg.senderId, payload: env.f, id: msg.id });
      return;
    }
    enrichSender(msg, env);
    renderEnvelope(msg, env);
    // مراجعة 2026-12-21: إعلان الوارد لقارئ الشاشة — منطقة حية واحدة خارج
    // سجل الرسائل فلا يُعاد قراءة التاريخ، ورسائلي أنا لا تُعلن.
    // للرسائل في محادثة غير مفتوحة: شارة غير المقروء في القائمة إشعارها.
    if (!msg.mine) {
      const live = document.getElementById("sr-live");
      if (live) live.textContent = t("a11yNewMessage") + " " + (msg.senderName || "") + ": " + String((env && env.x) || "").slice(0, 120);
    }
    markRead();
    autoReplyMaybe(msg, env, conv).catch(() => {});
  });

  // F4-ت26: الرد التلقائي — عميل خالص، لا يُخبر الخادم بحالة المشغول أبدًا
  async function autoReplyMaybe(msg, env, conv) {
    try {
      if (!env || !env.x || msg.mine) return;
      if (typeof YijLocalRules === "undefined" || !rulesLoaded) return;
      const rs = rulesState;
      if (!rs.busy) return;
      const win = YijLocalRules.parseWindow(rs.busyHours || "");
      const minutes = new Date().getHours() * 60 + new Date().getMinutes();
      const lastMap = JSON.parse(localStorage.getItem("yijeeb_autoreply_last") || "{}");
      const decision = YijLocalRules.autoReplyDecision({
        busy: rs.busy,
        senderId: msg.senderId,
        senderName: msg.senderName,
        exceptions: rs.busyExceptions || [],
        withinSchedule: YijLocalRules.withinWindow(minutes, win),
        lastSentAt: lastMap[conv.id] || 0,
        cooldownMs: 5 * 60 * 1000,
      });
      if (!decision) return;
      const key = conv.type === "dm" && conv.peerPublicKey
        ? await YijCrypto.deriveShared(state.myKeys.privateKey, conv.peerPublicKey)
        : null;
      if (!key) return;
      lastMap[conv.id] = Date.now();
      localStorage.setItem("yijeeb_autoreply_last", JSON.stringify(lastMap));
      const replyEnv = { k: "text", x: rs.busyText || "أنا مشغول حاليًا — سأجيبك لاحقًا.", f: state.user.id };
      const padded = YijCrypto.padToBucket(JSON.stringify(replyEnv), YijCrypto.PADDING_BUCKETS, 0).container;
      // v4-د8: AAD مثل بقية المسارات (ثابت WS-X) — كان الغلاف بلا ربط سياق، فيقبله
      // أي سياق DM يشارك مفتاح الهوية ذاته (نقل رسالة بين محادثتين يصير ممكنًا)
      const aad = conv.token
        ? "yijeeb-gw|conv:" + conv.id + "|kv:1"
        : "yijeeb-v2|conv:" + conv.id + "|snd:" + state.user.id + "|kv:1|t:text";
      const { ciphertext, iv } = await YijCrypto.encrypt(key, padded, aad);
      const wire = { localId: newLocalId(), ciphertext, iv, type: "text", ts: YijCrypto.obfuscateTs(Date.now()), key_version: 1 };
      if (conv.token) wire.tk = conv.token; else wire.conversationId = conv.id;
      await emitWithOutbox(wire);
    } catch { /* الرد التلقائي اختياري — فشله لا يمنع الاستقبال */ }
  }

  // F4-ت4: حل محادثة الوارد برمز التوجيه أو بالمعرف (توافق ترحيلي)
  function resolveIncomingConv(msg) {
    if (msg.tk) return state.convs.find((c) => c.token === msg.tk) || null;
    const cid = msg.conversationId != null ? msg.conversationId : msg._convId;
    return state.convs.find((c) => c.id === cid) || null;
  }
  // F4-ت4: هوية المرسل من داخل الحمولة المشفرة (env.f) — الاسم من خريطة الأعضاء المحلية
  function enrichSender(m, env) {
    if (env && env.f != null && m.senderId == null) m.senderId = env.f;
    if (m.senderId === state.user.id) { m.senderName = state.user.username; return; }
    if (m.senderName) return;
    const conv = state.activeConv;
    const map = conv && state.membersMap[conv.id];
    m.senderName = (map && map[m.senderId])
      || (conv && conv.type === "dm" ? convTitle(conv) : (m.senderId != null ? String(m.senderId) : "•"));
  }

  state.socket.on("message:ack", ({ localId }) => {
    // F4-ت5: وصول مؤكد من الخادم — تُحذف من الصندوق الصادر
    if (localId) outboxRemove(localId).catch(() => {});
  });

  state.socket.on("message:deleted", ({ id }) => {
    const el = document.querySelector(`[data-mid="${id}"]`);
    if (el) { el.style.opacity = "0"; setTimeout(() => el.remove(), 250); }
    state.envCache.delete(id);
    // F7-ت22: حذف الرسالة الجذرية يميت مثيل التطبيق
    if (typeof YijWebXDC !== "undefined" && state.activeConv) YijWebXDC.removeMessage(state.activeConv.id, id);
  });

  state.socket.on("message:edited", async ({ id, ciphertext, iv, senderId, keyVersion }) => {
    const el = document.querySelector(`[data-mid="${id}"]`);
    if (!el || !state.activeConv) return;
    const env = await openEnvelope({ id, ciphertext, iv, conversationId: state.activeConv.id, senderId, keyVersion, type: "text", gift: !!state.activeConv.token });
    if (!env) return;
    state.envCache.set(id, env);
    const span = el.querySelector(".text");
    if (span) span.textContent = env.x || "";
  });

  state.socket.on("typing", ({ name, isTyping, conversationId }) => {
    if (state.activeConv?.id === conversationId)
      $("typing").textContent = isTyping ? `${name} ${t("typing")}` : "";
  });

  state.socket.on("read", ({ conversationId, userId, messageId }) => {
    if (state.activeConv?.id !== conversationId || userId === state.user.id) return;
    // إصلاح: تعليم مقروء حتى آخر رسالة يحددها الحدث فقط — كان يعلّم كل رسائل المرسل
    document.querySelectorAll("#messages .msg.mine").forEach((msg) => {
      const mid = Number(msg.dataset.mid);
      if (!mid || mid > messageId) return;
      const s = msg.querySelector("small");
      if (s && !s.textContent.includes("✓✓")) s.textContent += " ✓✓";
    });
  });

  // F5-ت9: مزامنة حالة القراءة عبر أجهزة المالك — جهاز آخر قرأ فتُصفَّر العدّادات محليًا
  state.socket.on("read:sync", ({ conversationId }) => {
    const conv = state.convs.find((c) => c.id === conversationId);
    if (conv && (conv.unread || 0) > 0) { conv.unread = 0; renderList(); }
  });

  // F5-ت19: لوحة طلبات انضمام جديدة/قرارات — تحديث فوري للمضيف إن كانت المحادثة النشطة
  state.socket.on("room:requests", ({ conversationId }) => {
    if (state.activeConv && Number(conversationId) === state.activeConv.id) renderRoomRequests();
  });
  // F5-ت19: قبول المضيف لطلب الانضمام — الغرفة تُحمّل وتُفتح فورًا
  state.socket.on("room:joined", async ({ conversationId }) => {
    flashStatus(t("roomJoined"));
    await loadConversations().catch(() => {});
    const c = state.convs.find((x) => x.id === conversationId);
    if (c) await openConversation(c);
  });

  state.socket.on("message:rejected", async ({ reason }) => {
    if (reason === "key_version_mismatch" && state.activeConv) {
      state.activeKey = null;
      await ensureGroupKey(state.activeConv);
      $("typing").textContent = t("keyUpdated");
      setTimeout(() => ($("typing").textContent = ""), 2000);
    }
  });

  state.socket.on("group-key:updated", async ({ by, conversationId, forYou }) => {
    // المرحلة 3 (تقييم): علاج حي موجّه — مشرف لفّ المفتاح الحالي ليّ أنا تحديدًا
    if (forYou) {
      if (state.activeConv && state.activeConv.id === conversationId) {
        state.activeKey = null;
        await ensureGroupKey(state.activeConv);
      }
      return;
    }
    if (!state.activeConv || by === state.user.id) return;
    state.activeKey = null;
    await ensureGroupKey(state.activeConv);
  });

  // المرحلة 3 (تقييم): عضوية حيّة — انضمام/إزالة/أدوار + علاج وتدوير المفاتيح بأفضل جهد
  state.socket.on("member:added", async ({ conversationId, userId }) => {
    if (userId === state.user.id) {
      state.socket.emit("join", { conversationId });
      await loadConversations().catch(() => {});
      return;
    }
    // مشرف متصل يلفّ المفتاح الحالي للعضو الجديد فورًا (for-member)
    if (!state.activeConv || state.activeConv.id !== conversationId || !state.activeKey || state.activeConv.type === "dm") return;
    try {
      const { members } = await api(`/api/conversations/${conversationId}/members`);
      const me = members.find((m) => m.id === state.user.id);
      const target = members.find((m) => m.id === userId);
      // KWAEN-4 (CR-002): لا لفّ لمفتاح عام لا يشتق منه عنوان العضو المعلن
      if (!me || !["owner", "admin"].includes(me.role) || !target || !(await peerKeyVerified(target.public_key, target.address))) return;
      const st = await api(`/api/conversations/${conversationId}/key-state`);
      if (st.mine !== st.current) return;
      // W3 (CR-010): الغلاف مربوط بسياقه — (convId, الإصدار, مالك المفتاح, عضو المستقبل)
      const aad = YijCrypto.groupKeyAAD(conversationId, st.current, state.myKeys.publicKey, target.public_key);
      const w = await YijCrypto.wrapGroupKeyForMember(state.activeKey, state.myKeys.privateKey, target.public_key, aad);
      await api(`/api/conversations/${conversationId}/group-key/for-member`, { method: "POST", body: JSON.stringify({ userId, ...w }) });
    } catch { /* العلاج اختياري — من فاته سيعالج عند الفتح */ }
  });
  state.socket.on("member:removed", async ({ conversationId, userId }) => {
    if (userId === state.user.id) { // أُزلت — لن تصلني مفاتيح جديدة بعد الآن
      await loadConversations().catch(() => {});
      if (state.activeConv && state.activeConv.id === conversationId) { $("back").click(); flashStatus(t("removedFromGroup")); }
      return;
    }
    // تدوير فوري من مشرف متصل — وحدة التدوير نفسها؛ العلم الخادمي يضمنه عند الفتح أيضًا
    if (!state.activeConv || state.activeConv.id !== conversationId || !state.activeKey || state.activeConv.type === "dm") return;
    try {
      await rotateGroupKey(state.activeConv);
    } catch { try { state.activeKey = null; await ensureGroupKey(state.activeConv); } catch { /* سبقنا مشرف آخر */ } }
  });
  state.socket.on("member:role", async ({ userId, role }) => {
    if (userId === state.user.id) {
      await loadConversations().catch(() => {});
      flashStatus(t(role === "admin" ? "nowAdmin" : "nowMember"));
    }
  });
  // المرحلة 3-ت3 (تقييم): تبديل هوية الطرف لحظيًا — تكميل لكشف WS-X عند الفتح
  state.socket.on("peer-key:changed", async ({ userId }) => {
    try {
      const c = state.convs.find((x) => x.type === "dm" && x.peerId === userId);
      if (c) localStorage.removeItem("yijeeb-pk-" + c.id); // إعادة مسح TOFU عند الفتح التالي
    } catch { /* تخزين اختياري */ }
    await loadConversations().catch(() => {});
    if (state.activeConv && state.activeConv.type === "dm" && state.activeConv.peerId === userId) {
      alert(t("keyChanged"));
      $("back").click();
    }
  });

  // ===== Calls signaling =====
  state.socket.on("call:incoming", onIncomingCall);
  state.socket.on("call:answered", onCallAnswered);
  state.socket.on("call:ice", onCallIce);
  state.socket.on("call:renegotiate", onCallRenegotiate); // المرحلة 3-ت6: إعادة تفاوض محروسة
  state.socket.on("call:rejected", () => { endCallLocal(); flashStatus(t("callRejected")); });
  state.socket.on("call:cancelled", () => { if (call.role === "callee") { endCallLocal(); flashStatus(t("callEnded")); } });
  state.socket.on("call:ended", () => { endCallLocal(); flashStatus(t("callEnded")); });
  state.socket.on("call:taken", () => { if (call.role === "callee" && !call.accepted) endCallLocal(); });
  state.socket.on("call:error", ({ reason }) => {
    if (reason === "glare") { endCallLocal(); return; } // المرحلة 3-ت6: تنازل صامت — عرض الفائز يرنّ تاليًا
    const wasActive = !!call.pc;
    endCallLocal();
    if (!wasActive) return;
    const map = { offline: "callOffline", busy: "callBusy", forbidden: "callForbidden" };
    flashStatus(t(map[reason] || "callFailed"));
  });
}

function updateDmStatus() {
  const c = state.activeConv;
  if (!c || c.type !== "dm") return;
  $("status").textContent = state.online.has(c.peerId) ? t("online") : t("offline");
}

function updateConvBump(msg, convResolved) {
  const conv = convResolved || state.convs.find((c) => c.id === (msg._convId || msg.conversationId));
  if (!conv) return;
  conv.lastTime = msg.time;
  const isMine = msg.mine === true || msg.senderId === state.user.id;
  if (!state.activeConv || conv.id !== state.activeConv.id || isMine) {
    conv.unread = (conv.unread || 0) + 1;
  }
  state.convs.sort((a, b) => (b.lastTime || b.createdAt) - (a.lastTime || a.createdAt));
  renderList();
}

// ===== CONVERSATIONS =====
async function loadConversations() {
  const { conversations } = await api("/api/conversations");
  state.convs = conversations;
  renderList();
}

// F4-ت5: جلب ما فات خلال الانقطاع — تحديث القائمة ثم الباكفيل التزايدي (ت9-ج)؛
// والاحتياط بلا مؤشر معروف: إعادة بناء كاملة كما في الأصل
async function refreshMissed() {
  try {
    await loadConversations();
    const conv = state.activeConv;
    if (!conv) return;
    if (await backfillMissed()) return;
    const data = await api(`/api/conversations/${conv.id}/messages`);
    // v4-د5: حارس سباق تبديل المحادثة — الـawait أعلاه يفتح نافذة يبدّل فيها المستخدم
    // المحادثة؛ المتابعة كانت تمسح DOM المحادثة الجديدة وترسم رسائل القديمة فيها
    if (state.activeConv !== conv) return;
    $("messages").innerHTML = "";
    state.hasMoreMessages = !!data.hasMore;
    state.oldestId = data.messages.length ? data.messages[0].id : null;
    $("load-older").classList.toggle("hidden", !state.hasMoreMessages);
    for (const m of data.messages) {
      if (state.activeConv !== conv) return; // التبديل منتصف الحلقة: لا رسم في محادثة غريبة
      const env = await openEnvelope(m);
      if (state.activeConv !== conv) return;
      renderEnvelope(m, env);
    }
    markRead();
  } catch { /* فشل الجلب — المحاولة القادمة عند أي حدث تُصلح الحالة */ }
}

// ت9-ج (نمط TangSengDaoDao المُكيّف): باكفيل تزايدي للمحادثة النشطة من آخر
// معرف معروض — المؤشر معرف الرسالة الخادمي الموجود أصلًا، يُشتق من DOM
// الجهاز ولا يُخزن لدى الخادم، ويُرسل فقط كمعامل استعلام في نقطة التاريخ
// القائمة (صفر ميتاداتا جديدة). إزالة تكرار مضاعفة: envCache (فك) +
// data-mid (عرض) — الرسالة التي وصلت حيًّا لا تُرسم مرة ثانية من الباكفيل.
// يعيد true إن نجح المسار التزايدي (حتى بلا رسائل فائتة) — فيتخطى المسح الكامل.
function lastRenderedMid() {
  let best = 0;
  for (const el of document.querySelectorAll("#messages .msg[data-mid]")) {
    const n = Number(el.dataset.mid);
    if (Number.isFinite(n) && n > best) best = n;
  }
  return best || null;
}
// حارس تسلسل (لا تخطي): استدعاءان متزامنان (connect + تحديث) يُنفذان بالترتيب
// واحدة بعد الأخرى — لا سباق بين حلقتين، ولا ضياع باكفيل لأن كل استدعاء
// ينفذ فعليًا عند نوبته بدل إهماله إن كانت حلقة أخرى جارية.
let backfillChain = Promise.resolve();
async function backfillMissed() {
  const run = backfillChain.catch(() => { /* حلقة سابقة فشلت — نكمل */ }).then(() => backfillRun());
  backfillChain = run;
  return run;
}
async function backfillRun() {
  const conv = state.activeConv;
  if (!conv) return false;
  const cursor = lastRenderedMid();
  if (!cursor) return false; // لا شيء معروض — مسار الاحتياط (إعادة البناء)
  let after = cursor, pages = 0, added = false;
  while (pages < 5) {
    const data = await api(`/api/conversations/${conv.id}/messages?after=${after}`);
    if (state.activeConv !== conv) return added; // v4-د5: حارس تبديل المحادثة
    const rows = data.messages || [];
    for (const m of rows) {
      if (document.querySelector(`[data-mid="${m.id}"]`)) continue;
      if (state.activeConv !== conv) return added;
      try {
        const env = await openEnvelope(m);
        if (state.activeConv !== conv) return added;
        renderEnvelope(m, env);
        added = true;
      } catch (e) {
        // رسالة فاسدة واحدة لا تُوقف الدفعة — البقية تصل، والفاشلة يلتقطها
        // الحدث الحي أو الباكفيل التالي (نمط TangSengDaoDao المكيّف)
        console.warn("backfill row skipped:", m.id, e && e.message);
      }
    }
    if (!data.hasMore || !rows.length) break;
    after = rows[rows.length - 1].id;
    pages++;
  }
  if (added) markRead();
  return true;
}

function convTitle(c) {
  return c.type === "dm" ? (c.peerUsername || "DM") : (c.name || t("dm"));
}

function buildConvRow(c) {
  const el = document.createElement("div");
  el.className = "conv";
  el.appendChild(makeAvatar(convTitle(c)));
  const body = document.createElement("div");
  body.className = "conv-body";
  const top = document.createElement("div"); top.className = "conv-top";
  const b = document.createElement("b"); b.textContent = (c.type === "channel" ? "📢 " : c.type === "group" ? "👥 " : "") + convTitle(c);
  const time = document.createElement("time"); time.textContent = c.lastTime ? fmtTime(c.lastTime) : "";
  top.append(b, time);
  const bottom = document.createElement("div"); bottom.className = "conv-bottom";
  const sub = document.createElement("small");
  sub.textContent = c.type === "dm" ? t("dm") : t("membersCount", c.members);
  bottom.appendChild(sub);
  if (c.unread > 0 && c.id !== state.activeConv?.id) {
    const bd = document.createElement("span"); bd.className = "badge"; bd.textContent = c.unread;
    bottom.appendChild(bd);
  }
  body.append(top, bottom);
  el.appendChild(body);
  // N6: علامة التثبيت + قائمة سياق للتثبيت — محلي خالص، لا يصل الخادم أبدًا
  if (state.pins[String(c.id)] != null) {
    const pin = document.createElement("span");
    pin.className = "pin-tag";
    pin.textContent = "📌";
    el.appendChild(pin);
  }
  // N5: علامة التسمية المحلية — جديدها على الجهاز المشفر، والخادم لا يراها أصلًا
  if (labelsReady && typeof YijConvLabels !== "undefined") {
    const lv = YijConvLabels.labelFor(state.labels, c.id);
    if (lv) {
      const tag = document.createElement("span");
      tag.className = "lbl-tag lbl-" + lv.l;
      tag.textContent = "🏷 " + t(LABEL_I18N[lv.l] || lv.l);
      el.appendChild(tag);
    }
  }
  el.addEventListener("contextmenu", (e) => { e.preventDefault(); showConvMenu(c, el); });
  el.addEventListener("click", () => openConversation(c));
  return el;
}

// N6: قائمة سياق صف المحادثة — تثبيت/إلغاء تثبيت (النمط نفسه لقوائم الرسائل)
function showConvMenu(c, anchorEl) {
  document.querySelectorAll(".msg-menu").forEach((e) => e.remove());
  const menu = document.createElement("div"); menu.className = "msg-menu";
  const isPinned = state.pins[String(c.id)] != null;
  const btn = document.createElement("button");
  btn.textContent = (isPinned ? "📌 " : "📍 ") + t(isPinned ? "unpinConv" : "pinConv");
  btn.addEventListener("click", () => {
    menu.remove();
    if (typeof YijListFilters === "undefined") return;
    const r = YijListFilters.togglePin(state.pins, c.id, Date.now());
    state.pins = r.pins;
    pinsSave();
    renderList();
  });
  menu.appendChild(btn);
  // N5: تسمية المحادثة — ثلاث تسميات محلية + إزالة (نمط قائمة التثبيت نفسه)
  // الحارس labelsReady يمنع سباق الجلب: وضع تسمية قبل اكتمال التحميل كان يُمحى
  if (labelsReady && typeof YijConvLabels !== "undefined") {
    const lblTitle = document.createElement("button");
    lblTitle.disabled = true; lblTitle.style.opacity = "0.6";
    lblTitle.textContent = "🏷 " + t("lblMenuTitle");
    menu.appendChild(lblTitle);
    const cur = YijConvLabels.labelFor(state.labels, c.id);
    for (const l of YijConvLabels.CONVO_LABELS) {
      const lb = document.createElement("button");
      lb.textContent = (cur && cur.l === l ? "✓ " : "") + t(LABEL_I18N[l] || l);
      lb.addEventListener("click", () => {
        menu.remove();
        const r = YijConvLabels.setLabel(state.labels, c.id, l, Date.now());
        if (!r.set) flashStatus(t("lblMax"));
        state.labels = r.labels;
        labelsSave();
        renderList();
      });
      menu.appendChild(lb);
    }
    const lx = document.createElement("button");
    lx.textContent = "✕ " + t("lblClear");
    lx.addEventListener("click", () => {
      menu.remove();
      const r = YijConvLabels.setLabel(state.labels, c.id, null, Date.now());
      state.labels = r.labels;
      labelsSave();
      renderList();
    });
    menu.appendChild(lx);
  }
  placeMenu(menu, anchorEl);
}

// N6: رقائق المرشحات + زر البحث الشامل (ن9) — فوق القائمة، كلها محلية
const FILTER_I18N = { all: "filterAll", unread: "filterUnread", groups: "filterGroups", pinned: "filterPinned" };
function renderConvFilters() {
  const bar = $("conv-filters");
  if (!bar) return;
  bar.innerHTML = "";
  if (typeof YijListFilters === "undefined") return;
  const counts = YijListFilters.filterCounts(state.convs, state.pins, state.activeConv ? state.activeConv.id : null);
  for (const f of YijListFilters.LIST_FILTERS) {
    const chip = document.createElement("button");
    chip.className = "f-chip" + (state.listFilter === f ? " active" : "");
    chip.textContent = t(FILTER_I18N[f] || f) + (counts[f] ? " " + counts[f] : "");
    chip.addEventListener("click", () => { state.listFilter = f; renderList(); });
    bar.appendChild(chip);
  }
  const sb = document.createElement("button");
  sb.className = "f-chip f-gsearch";
  sb.textContent = "🔍 " + t("gSearchBtn");
  sb.addEventListener("click", () => openGSearch());
  bar.appendChild(sb);
}

function renderList() {
  const list = $("list");
  list.innerHTML = "";
  renderConvFilters();
  // N6: المرشح والمثبتات أولًا — القائمة تعرض ما يراه المستخدم فعلًا
  const shown = (typeof YijListFilters !== "undefined")
    ? YijListFilters.applyFilter(state.convs, state.listFilter, state.pins, state.activeConv ? state.activeConv.id : null)
    : state.convs;
  if (!shown.length) {
    const emptyKey = state.listFilter === "pinned" ? "noPinned"
      : state.listFilter === "unread" ? "noUnread" : "emptyConvs";
    list.innerHTML = `<p class="empty">${esc(t(emptyKey))}</p>`;
  } else {
    for (const c of shown) list.appendChild(buildConvRow(c));
  }
  // G-2: شارة غير المقروء الإجمالية على نافذة دردشة
  const tb = $("tab-chats-badge");
  if (tb) {
    const total = state.convs.reduce((s, c) => s + ((c.id !== state.activeConv?.id && c.unread > 0) ? c.unread : 0), 0);
    tb.textContent = total > 99 ? "99+" : String(total);
    tb.classList.toggle("hidden", total === 0);
  }
}

/* ================== G-2: النوافذ الخمس — دردشة · مجموعات · حالات · المساعد · اتصال ==================
   الترتيب من اليسار (شريط الشريط dir=ltr بإلزام): دردشة أول نافذة من اليسار عكس واتس،
   ثم المجموعات ثم الحالات ثم المساعد الذكي (بتمييز تدرجي كالتطبيقات الكبيرة) ثم الاتصال. */
const TAB_VIEWS = ["chats", "groups", "stories", "ai", "calls"];
state.currentTab = "chats";
function showTab(name) {
  if (!TAB_VIEWS.includes(name)) name = "chats";
  state.currentTab = name;
  const map = { chats: $("list"), groups: $("list-groups"), stories: $("stories-view"), ai: $("asst-panel"), calls: $("calls-view") };
  for (const n of TAB_VIEWS) {
    if (map[n]) map[n].classList.toggle("hidden", n !== name);
  }
  // N6: رقائق المرشحات والبحث الشامل — نافذة الدردشة فقط
  const cf = $("conv-filters");
  if (cf) cf.classList.toggle("hidden", name !== "chats");
  document.querySelectorAll("#tabbar .tabbtn").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  if (name === "groups") renderGroups();
  if (name === "stories") openStories();
  if (name === "calls") renderCalls();
}
window.showTab = showTab; // وحدتا المساعد والوكلاء تفتحان نافذة AI

document.querySelectorAll("#tabbar .tabbtn").forEach((b) => b.addEventListener("click", () => {
  if (state.activeConv) return; // داخل محادثة مفتوحة — الشريط مخفي أصلاً
  showTab(b.dataset.tab);
}));

function renderGroups() {
  const box = $("groups-items");
  if (!box) return;
  box.innerHTML = "";
  const groups = state.convs.filter((c) => c.type !== "dm");
  if (!groups.length) {
    box.innerHTML = `<p class="empty">${esc(t("noGroups"))}</p>`;
    return;
  }
  for (const c of groups) box.appendChild(buildConvRow(c));
}

/* ================== G-3: المكالمات — اتصال سريع + سجل محلي على الجهاز فقط ================== */
function callLogAll() {
  try { const v = JSON.parse(localStorage.getItem("yijeeb_calllog") || "[]"); return Array.isArray(v) ? v : []; }
  catch { return []; }
}
function callLogSave(list) {
  try { localStorage.setItem("yijeeb_calllog", JSON.stringify(list.slice(0, 100))); } catch { /* اختياري */ }
}
function callLogPush(entry) {
  const list = callLogAll();
  list.unshift(entry);
  callLogSave(list);
  if (state.currentTab === "calls") renderCalls();
}
function renderCalls() {
  const dmBox = $("calls-dm-list"), logBox = $("calls-log");
  if (!dmBox || !logBox) return;
  dmBox.innerHTML = "";
  const dms = state.convs.filter((c) => c.type === "dm");
  if (!dms.length) dmBox.innerHTML = `<p class="empty">${esc(t("callQuickEmpty"))}</p>`;
  for (const c of dms) {
    const row = document.createElement("div");
    row.className = "conv";
    row.appendChild(makeAvatar(convTitle(c)));
    const body = document.createElement("div"); body.className = "conv-body";
    const b = document.createElement("b"); b.textContent = convTitle(c);
    const s = document.createElement("small"); s.textContent = t("dm");
    body.append(b, s);
    const btn = document.createElement("button");
    btn.className = "icon call-now"; btn.textContent = "📞";
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      await openConversation(c);
      startCall(false);
    });
    row.appendChild(body);
    row.appendChild(btn);
    dmBox.appendChild(row);
  }
  logBox.innerHTML = "";
  const log = callLogAll();
  if (!log.length) { logBox.innerHTML = `<p class="empty">${esc(t("callLogEmpty"))}</p>`; return; }
  for (const e of log) {
    const conv = state.convs.find((c) => c.type === "dm" && c.peerId === e.peer);
    const name = conv ? convTitle(conv) : (e.name || "—");
    const el = document.createElement("div");
    el.className = "conv call-log-item" + (e.missed ? " missed" : "");
    const ico = document.createElement("span");
    ico.className = "cl-dir"; ico.textContent = e.missed ? "✕" : (e.dir === "out" ? "↗" : "↘");
    const body = document.createElement("div"); body.className = "conv-body";
    const top = document.createElement("div"); top.className = "conv-top";
    const b = document.createElement("b"); b.textContent = name;
    const time = document.createElement("time"); time.textContent = fmtTime(e.at);
    top.append(b, time);
    const bottom = document.createElement("div"); bottom.className = "conv-bottom";
    const s = document.createElement("small");
    s.textContent = (e.missed ? t("callMissed") : e.dir === "out" ? t("callOut") : t("callIn"))
      + (e.video ? " · " + t("callVideo") : "") + (e.dur > 0 ? " · " + YijUtil.fmtDur(e.dur) : "");
    bottom.appendChild(s);
    body.append(top, bottom);
    el.append(ico, makeAvatar(name), body);
    logBox.appendChild(el);
  }
}

/* ================== N2/N3/N4: وضع التاجر — طلب مشفر + تذكير محلي + لوحة تاجر ==================
   الحاوية الذهبية: حمولة الطلب {k:"order"} داخل التشفير نفسه، والنوع الخارجي يبقى نصًا —
   لا نوع خادمي جديد. السجل والإحصاءات والتذكيرات كلها على الجهاز: الخادم أعمى حتى في التجارة. */
const ORD_I18N = { received: "ordReceived", preparing: "ordPreparing", onway: "ordOnway", delivered: "ordDelivered" };
const LABEL_I18N = { new: "lblNew", prep: "lblPrep", done: "lblDone" }; // N5
let mLedger = {};
let mLedgerReady = false;
let merchantTimerStarted = false;
let merchantTimerHandle = null; // جولة 2026-12 (RV-ع17): يُلغى عند الخروج — كان يظل ينبض بلا مستخدم
let tokenRefreshTimer = null; // YJ-11 (ADR-008): نبض التجديد الاستباقي — يُلغى عند الخروج
let tokenVisibilityHookAdded = false; // YJ-11 (مراجعة 2026-12-17): خطّاف العودة من الخلفية يُسجّل مرة واحدة
let webxdcListenerAdded = false; // جولة 2026-12 (RV-ع16): مستمع postMessage مرة واحدة
const remindDismissed = {}; // صرف التذكير لكل جلسة — لا يُعاد إزعاج طلب صُرف
function mLedgerKey() {
  return "yijeeb_mledger_" + (state.user ? state.user.id : "x");
}
function mLedgerLoad() {
  if (typeof YijMerchant === "undefined") return;
  try {
    const v = JSON.parse(localStorage.getItem(mLedgerKey()) || "{}");
    if (v && typeof v === "object" && !Array.isArray(v)) mLedger = v;
  } catch { mLedger = {}; }
  mLedgerReady = true;
  refreshMerchantAlerts();
}
function mLedgerSave() {
  try {
    if (typeof YijMerchant !== "undefined") YijMerchant.trimLedger(mLedger);
    localStorage.setItem(mLedgerKey(), JSON.stringify(mLedger));
  } catch { /* السجل اختياري — لا يمنع الإرسال */ }
}
// N1: الكتالوج المشفر — سجل محلي لكل محادثة (أحدث إصدار يفوز) بمفتاح لكل مستخدم،
// ومسودة محرر تُحفظ محليًا ولا تُرسل إلا بموافقة صريحة (نمط الموافقة المرتبطة)
let mCatalog = {};
let mCatalogReady = false;
let catDraft = null;
function mCatalogKey() {
  return "yijeeb_mcatalog_" + (state.user ? state.user.id : "x");
}
function catDraftKey() {
  return "yijeeb_mcatalog_draft_" + (state.user ? state.user.id : "x");
}
function mCatalogLoad() {
  if (typeof YijCatalog === "undefined") return;
  try {
    const v = JSON.parse(localStorage.getItem(mCatalogKey()) || "{}");
    if (v && typeof v === "object" && !Array.isArray(v)) mCatalog = v;
  } catch { mCatalog = {}; }
  try { catDraft = JSON.parse(localStorage.getItem(catDraftKey()) || "[]"); } catch { catDraft = []; }
  if (!Array.isArray(catDraft)) catDraft = [];
  mCatalogReady = true;
}
function mCatalogSave() {
  try {
    if (typeof YijCatalog !== "undefined") YijCatalog.trimCatalogs(mCatalog);
    localStorage.setItem(mCatalogKey(), JSON.stringify(mCatalog));
  } catch { /* اختياري — لا يمنع الإرسال */ }
}

/* ================== الجولة الثالثة: ن6 مرشحات ومثبتات · ن7 تفاعلات · ن8 تفريغ صوتي محلي · ن9 بحث موحد ==================
   القاعدة الذهبية نفسها: كل شيء محلي على الجهاز أو داخل الحاوية المشفرة {k} — لا نوع خادمي
   جديد ولا مسار إضافي، والخادم يبقى أعمى في كل خطوة (صفر ميتاداتا حتى في الطبقة اليومية). */

// N6: المثبتات — خريطة {convId: ts} بمفتاح لكل مستخدم (نمط سقوف الرتشة)
function pinsKey() {
  return "yijeeb_pins_" + (state.user ? state.user.id : "x");
}
function pinsLoad() {
  try {
    const v = JSON.parse(localStorage.getItem(pinsKey()) || "{}");
    if (v && typeof v === "object" && !Array.isArray(v)) state.pins = v;
    if (typeof YijListFilters !== "undefined") YijListFilters.trimPins(state.pins);
  } catch { state.pins = {}; }
}
function pinsSave() {
  try {
    if (typeof YijListFilters !== "undefined") YijListFilters.trimPins(state.pins);
    localStorage.setItem(pinsKey(), JSON.stringify(state.pins));
  } catch { /* اختياري */ }
}

// N5: التسميات المحلية المشفرة — تُخزّن مشفرة على الجهاز (نمط rulesBlob: AES-GCM
// بمفتاح PBKDF2 من سرّ الجهاز)، ولا تعبر الخادم أبدًا — الخادم لا يعلم بوجودها أصلًا
let labelsReady = false;
async function labelsLoad() {
  if (typeof YijConvLabels === "undefined" || typeof YijCrypto === "undefined") return;
  state.labels = {};
  try {
    const blob = await idbGet("labelsBlob_" + (state.user ? state.user.id : "x"));
    if (blob && blob.encrypted) {
      const pass = await rulesKeyPass();
      const key = await YijCrypto.derivePasswordKey(pass, blob.salt, blob.iterations || 600000);
      const v = await YijCrypto.decryptJson(key, blob);
      if (v && typeof v === "object" && !Array.isArray(v)) state.labels = v;
    }
    if (typeof YijConvLabels !== "undefined") YijConvLabels.trimLabels(state.labels);
  } catch { /* تالفة = تبدأ نظيفة (نمط RV-ع3) */ }
  labelsReady = true;
  renderList(); // التسميات تظهر على صفوف القائمة بعد الجلب
}
async function labelsSave() {
  try {
    if (typeof YijConvLabels !== "undefined") YijConvLabels.trimLabels(state.labels);
    const pass = await rulesKeyPass();
    const saltB64 = YijCrypto.b64(crypto.getRandomValues(new Uint8Array(16)));
    const key = await YijCrypto.derivePasswordKey(pass, saltB64, 600000);
    const payload = await YijCrypto.encryptJson(key, state.labels);
    await idbPut("labelsBlob_" + (state.user ? state.user.id : "x"),
      { encrypted: true, salt: saltB64, iterations: 600000, ...payload });
  } catch { /* التخزين اختياري — لا يمنع التسمية في الجلسة */ }
}

// N7: سجل التفاعلات المحلي {convId:{msgs,seen}} — تخطيط برid رسالة التفاعل فإعادة التغذية إسناد
let reactStore = {};
let reactReady = false;
function reactKey() {
  return "yijeeb_react_" + (state.user ? state.user.id : "x");
}
function reactLoad() {
  if (typeof YijReactions === "undefined") return;
  try {
    const v = JSON.parse(localStorage.getItem(reactKey()) || "{}");
    if (v && typeof v === "object" && !Array.isArray(v)) reactStore = v;
  } catch { reactStore = {}; }
  reactReady = true;
}
function reactSave() {
  try {
    if (typeof YijReactions !== "undefined") YijReactions.trimReactions(reactStore);
    localStorage.setItem(reactKey(), JSON.stringify(reactStore));
  } catch { /* اختياري */ }
}
// N7: إرسال تفاعل — حمولة {k:"react"} داخل الحاوية المشفرة، النوع الخارجي يبقى نصًا ثابتًا
async function sendReaction(mid, emoji) {
  if (!state.activeKey || !state.activeConv) return alert(t("keyNotReady"));
  const env = (typeof YijReactions !== "undefined") ? YijReactions.reactEnv(mid, emoji, state.user.id) : null;
  if (!env) return;
  env.f = state.user.id;
  const sealedEnv = await sealEnvelope(env);
  if (!sealedEnv) return; // تدقيق التقرير الخارجي: فشل حفظ حالة الرتشة — الإرسال ممنوع
  const { ciphertext, iv } = sealedEnv;
  const wire = {
    localId: newLocalId(),
    ciphertext, iv, type: "text", // الخادم لا يميز التفاعلات — صفر ميتاداتا
    ts: YijCrypto.obfuscateTs(Date.now()),
    key_version: state.activeConv.type === "dm" ? 1 : (state.activeKeyVersion || 1),
  };
  if (state.activeConv.token) wire.tk = state.activeConv.token;
  else wire.conversationId = state.activeConv.id;
  await emitWithOutbox(wire);
}
// N7: تغذية السجل من مظروف تفاعل وارد — ثم تحديث رقائق الرسالة الهدف إن ظاهرة
function reactFeed(m, env) {
  if (!reactReady || typeof YijReactions === "undefined") return;
  const v = YijReactions.isReactEnv(env);
  if (!v) return;
  const convId = m.conversationId != null ? m.conversationId : (state.activeConv && state.activeConv.id);
  YijReactions.applyReact(reactStore, {
    convId, mid: v.mid, emoji: v.emoji, sender: v.sender,
    rid: m.id, ts: Number(m.time) || Date.now(),
  });
  reactSave();
  renderReactChips(v.mid);
}
// رندرة رقائق التفاعل على فقاعة الرسالة الهدف (الطرفان كلاهما يتفاعل)
function renderReactChips(mid) {
  if (!state.activeConv || typeof YijReactions === "undefined") return;
  const bubble = document.querySelector(`[data-mid="${mid}"]`);
  if (!bubble) return;
  const chips = YijReactions.reactionsFor(reactStore, state.activeConv.id, mid);
  const mine = YijReactions.myReactions(reactStore, state.activeConv.id, mid, state.user.id);
  let row = bubble.querySelector(".react-row");
  if (!chips.length) { if (row) row.remove(); return; }
  if (!row) {
    row = document.createElement("div");
    row.className = "react-row";
    const small = bubble.querySelector("small");
    if (small) bubble.insertBefore(row, small); else bubble.appendChild(row);
  }
  row.innerHTML = "";
  for (const r of chips) {
    const chip = document.createElement("button");
    chip.className = "react-chip" + (mine.has(r.e) ? " mine" : "");
    chip.textContent = r.e + (r.n > 1 ? " " + r.n : "");
    chip.addEventListener("click", (ev) => { ev.stopPropagation(); sendReaction(mid, r.e); });
    row.appendChild(chip);
  }
}
// N7: شريط تفاعل سريع أعلى قائمة الرسالة (نص/صوتية/ملف — لطرفي المحادثة)
function addReactBar(menu, m) {
  if (typeof YijReactions === "undefined" || !m || m.id == null) return;
  const bar = document.createElement("div");
  bar.className = "react-bar";
  for (const e of YijReactions.REACT_EMOJIS) {
    const b = document.createElement("button");
    b.textContent = e;
    b.addEventListener("click", (ev) => { ev.stopPropagation(); menu.remove(); sendReaction(m.id, e); });
    bar.appendChild(b);
  }
  menu.appendChild(bar);
}

// N8: سجل التفريغ المحلي — كل تفريغ صريح المصدر (device = نموذج الجهاز، manual = إملاء المستخدم)
let trStore = {};
function trKey() {
  return "yijeeb_tr_" + (state.user ? state.user.id : "x");
}
function trLoad() {
  if (typeof YijVSearch === "undefined") return;
  // v4-د3: تفريغ الصوتيات = محتوى مستخدم — خزنة عند الفتح، ولا كتابة نصية على الإطلاق.
  // المقفلة: بقاء في الذاكرة لهذه الجلسة (الميزة تعمل دون أثر at-rest)
  (async () => {
    try {
      let v = null;
      if (typeof YijVault !== "undefined" && YijVault.isUnlocked()) v = await YijVault.get(trKey());
      if (v == null) {
        const raw = localStorage.getItem(trKey());
        if (raw) {
          v = JSON.parse(raw);
          if (typeof YijVault !== "undefined" && YijVault.isUnlocked()) { YijVault.put(trKey(), JSON.stringify(v)).catch(() => {}); localStorage.removeItem(trKey()); }
        }
      }
      if (v && typeof v === "object" && !Array.isArray(v)) trStore = v;
    } catch { /* */ }
  })();
}
function trSave() {
  try {
    if (typeof YijVSearch !== "undefined") YijVSearch.trimTranscripts(trStore);
    if (typeof YijVault !== "undefined" && YijVault.isUnlocked()) { YijVault.put(trKey(), JSON.stringify(trStore)).catch(() => {}); return; }
    /* خزنة مقفلة: لا localStorage — النص يبقى في الذاكرة لهذه الجلسة فقط */
  } catch { /* اختياري */ }
}

// N9: الفهرس الموحد — يتغذى من كل ما فُكّ محليًا (نص/صوت مفكوك/ملف)، بسقف محلي
let gidx = {};
let gidxReady = false;
function gidxKey() {
  return "yijeeb_gidx_" + (state.user ? state.user.id : "x");
}
function gidxLoad() {
  if (typeof YijVSearch === "undefined") return;
  // v4-د3: نصوص الرسائل المفكوكة (حتى 1500×200) — خزنة عند الفتح ولا localStorage
  (async () => {
    try {
      let v = null;
      if (typeof YijVault !== "undefined" && YijVault.isUnlocked()) v = await YijVault.get(gidxKey());
      if (v == null) {
        const raw = localStorage.getItem(gidxKey());
        if (raw) {
          v = JSON.parse(raw);
          if (typeof YijVault !== "undefined" && YijVault.isUnlocked()) { YijVault.put(gidxKey(), JSON.stringify(v)).catch(() => {}); localStorage.removeItem(gidxKey()); }
        }
      }
      if (v && typeof v === "object" && !Array.isArray(v)) gidx = v;
    } catch { /* */ }
    gidxReady = true;
  })();
}
function gidxSave() {
  try {
    if (typeof YijVSearch !== "undefined") YijVSearch.trimIndex(gidx);
    if (typeof YijVault !== "undefined" && YijVault.isUnlocked()) { YijVault.put(gidxKey(), JSON.stringify(gidx)).catch(() => {}); return; }
    /* خزنة مقفلة: لا localStorage — الفهرس في الذاكرة لهذه الجلسة فقط */
  } catch { /* اختياري */ }
}
function gidxFeed(m, kind, text) {
  if (!gidxReady || typeof YijVSearch === "undefined") return;
  const convId = m.conversationId != null ? m.conversationId : (state.activeConv && state.activeConv.id);
  if (convId == null || m.id == null) return;
  const added = YijVSearch.indexAdd(gidx, {
    convId, mid: m.id, kind, text,
    who: m.senderName || "", ts: Number(m.time) || Date.now(),
  });
  if (added) gidxSave();
}

// a11y (قارئ شاشة/لوحة مفاتيح — بنود iPhone/VoiceOver المعلقة): عودة التركيز بعد
// إغلاق النوافذ — عنصر الفاتح يُحفظ عند فتح النافذة ويعاد إليه عند إغلاقها،
// والتركيز يدخل النافذة نفسها عند الفتح (الافتراضي أول عنصر قابل للتركيز)
const _modalFocus = new Map(); // id النافذة → عنصر الفاتح
function modalOpened(id) {
  try {
    const m = $(id);
    if (!m || m.classList.contains("hidden")) return;
    if (!_modalFocus.has(id)) _modalFocus.set(id, document.activeElement);
    const f = m.querySelector("input:not([type=hidden]):not([disabled]), button:not([disabled]), select, textarea, [tabindex]:not([tabindex=\"-1\"])");
    if (f) f.focus();
  } catch { /* لا نوافذ ولا تركيز في بيئات بلا DOM كامل */ }
}
function modalClosed(id) {
  try {
    const back = _modalFocus.get(id);
    _modalFocus.delete(id);
    if (back && document.contains(back) && back.offsetParent !== null) { back.focus(); return; }
    // الفاتح غائب عن الواجهة الحالية (تدفق تسجيل أخفى قسمه) — أول قابل للتركيز
    // في السطح الظاهر: الضمانة ألا يفقد التركيز إلى BODY بعد إغلاق النافذة
    const vis = [...document.querySelectorAll("button, input, select, textarea, [tabindex]")]
      .find((el) => !el.disabled && el.offsetParent !== null && !el.closest(".hidden"));
    if (vis) vis.focus();
  } catch { /* */ }
}

// N9: البحث الشامل — فهرس محلي عبر كل المحادثات، والنتيجة تقفز للرسالة في محادثتها
function openGSearch() {
  const modal = $("gsearch-modal");
  if (!modal) return;
  modal.classList.remove("hidden");
  modalOpened("gsearch-modal");
  $("gsearch-input").value = "";
  renderGResults("");
}
function renderGResults(q) {
  const box = $("gsearch-results");
  if (!box) return;
  box.innerHTML = "";
  if (!q || !q.trim()) {
    const hint = document.createElement("p");
    hint.className = "empty";
    hint.textContent = t("gSearchHint");
    box.appendChild(hint);
    return;
  }
  const hits = (typeof YijVSearch !== "undefined") ? YijVSearch.searchAll(gidx, q) : [];
  if (!hits.length) {
    const empty = document.createElement("p");
    empty.className = "empty";
    empty.textContent = t("gSearchEmpty");
    box.appendChild(empty);
    return;
  }
  const KIND_ICONS = { text: "💬", voice: "🎙", file: "📎" };
  for (const h of hits) {
    const conv = state.convs.find((c) => String(c.id) === String(h.convId));
    const row = document.createElement("button");
    row.className = "g-row";
    const b = document.createElement("b");
    b.textContent = (KIND_ICONS[h.kind] || "💬") + " " + (conv ? convTitle(conv) : t("dm"));
    const txt = document.createElement("span"); txt.className = "g-txt"; txt.textContent = h.x;
    const meta = document.createElement("small");
    meta.textContent = (h.who ? h.who + " · " : "") + fmtTime(h.ts);
    row.append(b, txt, meta);
    row.addEventListener("click", () => { $("gsearch-modal").classList.add("hidden"); modalClosed("gsearch-modal"); jumpToHit(h); });
    box.appendChild(row);
  }
}
// القفز للرسالة — نمط التمييز المؤقت نفسه في addQuote
function jumpToHit(h) {
  const conv = state.convs.find((c) => String(c.id) === String(h.convId));
  if (!conv) return;
  const openAndJump = async () => {
    if (!state.activeConv || String(state.activeConv.id) !== String(conv.id)) await openConversation(conv);
    const tryJump = (tries) => {
      const el = document.querySelector(`[data-mid="${h.mid}"]`);
      if (el) {
        el.scrollIntoView({ behavior: "smooth", block: "center" });
        el.style.transition = "box-shadow .3s";
        el.style.boxShadow = "0 0 0 2px var(--mint)";
        setTimeout(() => (el.style.boxShadow = ""), 1200);
      } else if (tries > 0) setTimeout(() => tryJump(tries - 1), 300);
    };
    tryJump(10);
  };
  openAndJump().catch(() => {});
}
$("gsearch-input").addEventListener("input", (e) => renderGResults(e.target.value));
$("close-gsearch").addEventListener("click", () => { $("gsearch-modal").classList.add("hidden"); modalClosed("gsearch-modal"); });
function catDraftSave() {
  try { localStorage.setItem(catDraftKey(), JSON.stringify(catDraft || [])); } catch { /* اختياري */ }
}
function catalogFeed(m, env) {
  if (!mCatalogReady || typeof YijCatalog === "undefined") return;
  const convId = m.conversationId != null ? m.conversationId : (state.activeConv && state.activeConv.id);
  const before = mCatalog[convId] ? mCatalog[convId].rev : 0;
  YijCatalog.applyCatalog(mCatalog, convId, env, Number(m.time) || Date.now());
  const after = mCatalog[convId] ? mCatalog[convId].rev : 0;
  if (after !== before) mCatalogSave();
}
function mLedgerFeed(m, env, mine) {
  if (!mLedgerReady || typeof YijMerchant === "undefined") return;
  const o = YijMerchant.isOrderEnv(env);
  if (!o) return;
  YijMerchant.applyEvent(mLedger, {
    sid: o.sid, state: o.state, ts: Number(m.time) || Date.now(), mine,
    convId: m.conversationId != null ? m.conversationId : (state.activeConv && state.activeConv.id),
  });
  mLedgerSave();
  refreshMerchantAlerts();
  updateOrderRemindBar();
  const modal = $("merchant-modal");
  if (modal && !modal.classList.contains("hidden")) renderMerchantDash();
}
function dispSid(sid) {
  return "#" + String(sid).slice(-4).toUpperCase();
}
function fmtWait(ms) {
  const min = Math.max(1, Math.round(ms / 60000));
  if (min < 60) return t("orderWaitMin").replace("{n}", min);
  return t("orderWaitHour").replace("{n}", Math.round(min / 60));
}
function newOrderId() {
  return "o" + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
}
function lastOpenOrderForConv(convId) {
  let best = null;
  for (const e of Object.values(mLedger)) {
    if (!e || String(e.convId) !== String(convId)) continue;
    if (e.state === "delivered") continue;
    if (!best || (e.createdAt || 0) > (best.createdAt || 0)) best = e;
  }
  return best;
}
async function sendOrderStatus(sid, stateName) {
  if (!state.activeKey || !state.activeConv) return alert(t("keyNotReady"));
  // v4-د13: تثبيت المحادثة قبل الـawait (نمط launchApp ذاته)
  const conv = state.activeConv;
  const env = YijMerchant.orderEnv(sid, stateName);
  if (!env) return;
  env.f = state.user.id;
  const sealedEnv = await sealEnvelope(env);
  if (!sealedEnv) return; // تدقيق التقرير الخارجي: فشل حفظ حالة الرتشة — الإرسال ممنوع
  const { ciphertext, iv } = sealedEnv;
  const wire = {
    localId: newLocalId(),
    ciphertext, iv, type: "text", // النوع الخارجي ثابت نصي — الخادم لا يميز الطلبات (zero metadata)
    ts: YijCrypto.obfuscateTs(Date.now()),
    key_version: conv.type === "dm" ? 1 : (state.activeKeyVersion || 1),
  };
  if (conv.token) wire.tk = conv.token;
  else wire.conversationId = conv.id;
  await emitWithOutbox(wire);
}
// N2: قائمة زر الطلب — طلب جديد أو تقدم الحالة الحالية للمحادثة
function showOrderPicker() {
  if (!state.activeKey || !state.activeConv) return alert(t("keyNotReady"));
  document.querySelectorAll(".msg-menu").forEach((e) => e.remove());
  const menu = document.createElement("div"); menu.className = "msg-menu";
  const active = lastOpenOrderForConv(state.activeConv.id);
  const title = document.createElement("button");
  title.disabled = true; title.style.opacity = "0.6";
  title.textContent = active
    ? "📋 " + t("orderTitle") + " " + dispSid(active.sid) + " — " + t(ORD_I18N[active.state] || active.state)
    : "📋 " + t("orderNew");
  menu.appendChild(title);
  if (active) {
    const cur = YijMerchant.stateIndex(active.state);
    for (let i = cur + 1; i < YijMerchant.ORDER_STATES.length; i++) {
      const s = YijMerchant.ORDER_STATES[i];
      const btn = document.createElement("button");
      btn.textContent = "→ " + t(ORD_I18N[s] || s);
      btn.onclick = () => { menu.remove(); sendOrderStatus(active.sid, s); };
      menu.appendChild(btn);
    }
    const nb = document.createElement("button");
    nb.textContent = "+ " + t("orderNew");
    nb.onclick = () => { menu.remove(); sendOrderStatus(newOrderId(), "received"); };
    menu.appendChild(nb);
  } else {
    const btn = document.createElement("button");
    btn.textContent = "→ " + t("ordReceived");
    btn.onclick = () => { menu.remove(); sendOrderStatus(newOrderId(), "received"); };
    menu.appendChild(btn);
  }
  placeMenu(menu, $("order-btn"));
}
// N2: بطاقة الطلب — رأس بحالة + خطوات تقدم + زر الانتقال للحالة التالية (لطرفَي المحادثة)
function appendOrderCard(m, env, prepend = false) {
  const mine = m.senderId === state.user.id;
  const div = document.createElement("div");
  div.className = "msg " + (mine ? "mine" : "other");
  div.dataset.mid = m.id;
  if (!mine) {
    const who = document.createElement("div"); who.className = "who"; who.textContent = m.senderName;
    div.appendChild(who);
  }
  const card = document.createElement("div"); card.className = "order-card";
  const head = document.createElement("div"); head.className = "ord-head";
  const b = document.createElement("b"); b.textContent = t("orderTitle") + " " + dispSid(env.o.sid);
  const chip = document.createElement("span"); chip.className = "ord-chip ord-" + env.o.s;
  chip.textContent = t(ORD_I18N[env.o.s] || env.o.s);
  head.append(b, chip);
  const steps = document.createElement("div"); steps.className = "ord-steps";
  const cur = YijMerchant.stateIndex(env.o.s);
  for (let i = 0; i < YijMerchant.ORDER_STATES.length; i++) {
    const st = document.createElement("span");
    st.className = "ord-step" + (i < cur ? " done" : i === cur ? " cur" : "");
    st.textContent = t(ORD_I18N[YijMerchant.ORDER_STATES[i]]);
    steps.appendChild(st);
  }
  card.append(head, steps);
  if (env.o.n) {
    const note = document.createElement("small"); note.className = "ord-note"; note.textContent = env.o.n;
    card.appendChild(note);
  }
  const nxt = YijMerchant.nextState(env.o.s);
  if (nxt) {
    const adv = document.createElement("button"); adv.className = "ord-advance";
    adv.textContent = "→ " + t(ORD_I18N[nxt] || nxt);
    adv.addEventListener("click", () => sendOrderStatus(env.o.sid, nxt));
    card.appendChild(adv);
  }
  const small = document.createElement("small");
  small.textContent = fmtTime(m.time) + (mine ? " ✓" : "");
  div.append(card, small);
  if (prepend) $("messages").prepend(div); else $("messages").appendChild(div);
  if (!prepend) $("messages").scrollTop = $("messages").scrollHeight;
}
// N1: بطاقة الكتالوج — بنود وأسعار داخل الحاوية المشفرة + شارة توثيق المفتاح (ن10) للـDM
function appendCatalogCard(m, env, prepend = false) {
  const mine = m.senderId === state.user.id;
  const v = YijCatalog.isCatalogEnv(env);
  if (!v) return;
  const div = document.createElement("div");
  div.className = "msg " + (mine ? "mine" : "other");
  div.dataset.mid = m.id;
  if (!mine) {
    const who = document.createElement("div"); who.className = "who"; who.textContent = m.senderName;
    div.appendChild(who);
  }
  const card = document.createElement("div"); card.className = "cat-card";
  const head = document.createElement("div"); head.className = "cat-head";
  const b = document.createElement("b"); b.textContent = "🛍️ " + t("catTitle");
  const rev = document.createElement("span"); rev.className = "cat-rev";
  rev.textContent = t("catRev").replace("{n}", String(v.rev));
  head.append(b, rev);
  card.appendChild(head);
  // ن10: شارة توثيق مفتاح المرسل في الـDM — الثقة تُبنى للناس لا للمهندسين
  const conv = state.activeConv;
  if (conv && conv.type === "dm") {
    const badge = document.createElement("span");
    badge.className = "cat-badge " + (isVerified(conv.id) ? "ok" : "warn");
    badge.textContent = t(isVerified(conv.id) ? "catVerified" : "catUnverified");
    card.appendChild(badge);
  }
  const list = document.createElement("div"); list.className = "cat-list";
  for (const it of v.items) {
    const row = document.createElement("div"); row.className = "cat-item";
    const name = document.createElement("b"); name.textContent = it.n;
    const price = document.createElement("span"); price.className = "cat-price"; price.textContent = it.p;
    row.append(name, price);
    if (it.d) { const d = document.createElement("small"); d.textContent = it.d; row.appendChild(d); }
    list.appendChild(row);
  }
  card.appendChild(list);
  const small = document.createElement("small");
  small.textContent = fmtTime(m.time) + (mine ? " ✓" : "");
  div.append(card, small);
  if (prepend) $("messages").prepend(div); else $("messages").appendChild(div);
  if (!prepend) $("messages").scrollTop = $("messages").scrollHeight;
}
// N1: إرسال الكتالوج — نفس مسار الطلب تمامًا: ختم داخل الحاوية بلا نوع خادمي جديد
async function sendCatalog() {
  if (!state.activeKey || !state.activeConv) return alert(t("keyNotReady"));
  if (!catDraft || !catDraft.length) return alert(t("catEmpty"));
  const prev = mCatalog[state.activeConv.id];
  const env = YijCatalog.catalogEnv(catDraft, (prev ? prev.rev : 0) + 1);
  if (!env) return alert(t("catMax"));
  env.f = state.user.id;
  const sealedEnv = await sealEnvelope(env);
  if (!sealedEnv) return; // تدقيق التقرير الخارجي: فشل حفظ حالة الرتشة — الإرسال ممنوع
  const { ciphertext, iv } = sealedEnv;
  const wire = {
    localId: newLocalId(),
    ciphertext, iv, type: "text", // النوع الخارجي ثابت نصي — الخادم لا يميز الكتالوجات (zero metadata)
    ts: YijCrypto.obfuscateTs(Date.now()),
    key_version: state.activeConv.type === "dm" ? 1 : (state.activeKeyVersion || 1),
  };
  if (state.activeConv.token) wire.tk = state.activeConv.token;
  else wire.conversationId = state.activeConv.id;
  await emitWithOutbox(wire);
  flashStatus(t("catSent"));
}
// N4: شريط التذكير — يظهر داخل المحادثة على جهاز التاجر لطلب تجاوز زمن الرد المقرر
function updateOrderRemindBar() {
  const bar = $("order-remind");
  if (!bar) return;
  if (!state.activeConv || typeof YijMerchant === "undefined") { bar.classList.add("hidden"); return; }
  const due = YijMerchant.dueFollowups(mLedger, { now: Date.now(), slaMs: YijMerchant.ORDER_DEFAULT_SLA_MS })
    .filter((d) => String(d.convId) === String(state.activeConv.id) && !remindDismissed[d.sid]);
  bar.innerHTML = "";
  if (!due.length) { bar.classList.add("hidden"); return; }
  bar.classList.remove("hidden");
  const d = due[0];
  const txt = document.createElement("span"); txt.className = "or-txt";
  txt.textContent = t("orderRemindBar").replace("{sid}", dispSid(d.sid)).replace("{min}", fmtWait(Date.now() - d.createdAt));
  const nudge = document.createElement("button"); nudge.className = "or-nudge";
  nudge.textContent = t("orderSendNudge");
  nudge.addEventListener("click", () => {
    $("msg-input").value = t("orderNudgeText");
    $("msg-input").focus();
  });
  const x = document.createElement("button"); x.className = "icon"; x.textContent = "✕";
  x.addEventListener("click", () => { remindDismissed[d.sid] = true; updateOrderRemindBar(); });
  bar.append(txt, nudge, x);
}
// N3: لوحة التاجر — عدّادات محلية خالصة + قائمة المتابعة، ولا نداء شبكي واحد
function refreshMerchantAlerts() {
  const btn = $("merchant-btn");
  if (!btn || typeof YijMerchant === "undefined") return;
  const due = YijMerchant.dueFollowups(mLedger, { now: Date.now(), slaMs: YijMerchant.ORDER_DEFAULT_SLA_MS });
  btn.classList.toggle("has-alert", due.length > 0);
}
function renderMerchantDash() {
  if (typeof YijMerchant === "undefined") return;
  const s = YijMerchant.merchantStats(mLedger, { now: Date.now(), slaMs: YijMerchant.ORDER_DEFAULT_SLA_MS });
  $("dash-orders").textContent = s.ordersToday;
  $("dash-unanswered").textContent = s.unansweredCount;
  $("dash-avg").textContent = s.avgFirstReplyMs != null ? fmtWait(s.avgFirstReplyMs) : "—";
  $("dash-done").textContent = s.deliveredToday;
  const box = $("dash-follow");
  box.innerHTML = "";
  if (!s.unansweredCount) { box.innerHTML = `<p class="empty">${esc(t("mDashNone"))}</p>`; return; }
  for (const u of s.unanswered) {
    const row = document.createElement("div");
    row.className = "dash-row" + (u.waitingMs >= YijMerchant.ORDER_DEFAULT_SLA_MS ? " late" : "");
    const b = document.createElement("b"); b.textContent = dispSid(u.sid);
    const conv = state.convs.find((c) => String(c.id) === String(u.convId));
    const name = document.createElement("small");
    name.textContent = (conv ? convTitle(conv) : "—") + " · " + fmtWait(u.waitingMs);
    const open = document.createElement("button"); open.className = "ghost"; open.textContent = t("mDashOpen");
    open.addEventListener("click", async () => {
      $("merchant-modal").classList.add("hidden");
      const c = state.convs.find((x) => String(x.id) === String(u.convId));
      if (c) await openConversation(c);
    });
    row.append(b, name, open);
    box.appendChild(row);
  }
}
// N1: محرر الكتالوج داخل لوحة التاجر — مسودة محلية خالصة، والإرسال بموافقة صريحة
function renderCatalogEditor() {
  const box = $("cat-items");
  if (!box || typeof YijCatalog === "undefined") return;
  box.innerHTML = "";
  if (!catDraft || !catDraft.length) { box.innerHTML = `<p class="empty">${esc(t("catEmpty"))}</p>`; return; }
  for (const it of catDraft) {
    const row = document.createElement("div"); row.className = "dash-row cat-draft-row";
    const b = document.createElement("b"); b.textContent = it.n;
    const p = document.createElement("small"); p.textContent = it.p + (it.d ? " · " + it.d : "");
    const x = document.createElement("button"); x.className = "ghost"; x.textContent = t("catRemove");
    x.addEventListener("click", () => {
      catDraft = catDraft.filter((e) => e.id !== it.id);
      catDraftSave(); renderCatalogEditor();
    });
    row.append(b, p, x);
    box.appendChild(row);
  }
}
$("cat-add").addEventListener("click", () => {
  if (typeof YijCatalog === "undefined") return;
  const name = String($("cat-name").value || "").trim();
  const price = String($("cat-price").value || "").trim();
  const desc = String($("cat-desc").value || "").trim();
  if (!name || !price) return;
  if (catDraft.length >= YijCatalog.CATALOG_MAX_ITEMS) { flashStatus(t("catMax")); return; }
  catDraft.push({
    id: YijCatalog.genItemId(),
    n: name.slice(0, YijCatalog.ITEM_NAME_MAX),
    p: price.slice(0, YijCatalog.ITEM_PRICE_MAX),
    ...(desc ? { d: desc.slice(0, YijCatalog.ITEM_DESC_MAX) } : {}),
  });
  $("cat-name").value = ""; $("cat-price").value = ""; $("cat-desc").value = "";
  catDraftSave(); renderCatalogEditor();
});
$("cat-send").addEventListener("click", async () => {
  $("merchant-modal").classList.add("hidden");
  await sendCatalog();
});
$("merchant-btn").addEventListener("click", () => {
  renderMerchantDash();
  renderCatalogEditor();
  renderWeeklyCard(); // N12: بطاقة أداء سبعة أيام — محلية خالصة
  renderBcAll(); // N11: قوائم البث المشفرة — محلية خالصة
  $("merchant-modal").classList.remove("hidden");
  modalOpened("merchant-modal");
});
$("close-merchant").addEventListener("click", () => { $("merchant-modal").classList.add("hidden"); modalClosed("merchant-modal"); });
$("order-btn").addEventListener("click", showOrderPicker);

/* ================== الجولة الرابعة: ن5 تسميات مشفرة · ن11 بث تجميعي بضوابط سبام · ن12 بطاقة أداء ==================
   القاعدة الذهبية نفسها: كل شيء محلي على الجهاز أو داخل الحاوية المشفرة — البث رسائل DM
   عادية لكل عميل بمفتاح محادثته هو (النوع الخارجي نص ثابت)، والخادم لا يرى القائمة
   ولا المحتوى ولا حتى علمًا بوجود بث — صفر ميتاداتا في طبقة الأعمال كلها. */

// N12: بطاقة أداء سبعة أيام — تُحسب محليًا من سجل طلبات التاجر (ن3) بلا نداء شبكة واحد
function renderWeeklyCard() {
  const box = $("wk-card");
  if (!box || typeof YijInsights === "undefined") return;
  const s = YijInsights.weeklyStats(mLedger, { now: Date.now() });
  box.innerHTML = "";
  const tbl = document.createElement("table");
  tbl.className = "wk-table";
  const hr = document.createElement("tr");
  for (const h of ["wkDay", "wkStarted", "wkAnswered", "wkAvg"]) {
    const th = document.createElement("th"); th.textContent = t(h); hr.appendChild(th);
  }
  tbl.appendChild(hr);
  const todayKey = YijInsights.dayKeyOf(Date.now());
  const yestKey = YijInsights.dayKeyOf(Date.now() - 86400000);
  for (const d of s.days) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.textContent = d.key === todayKey ? t("wkToday") : d.key === yestKey ? t("wkYesterday") : d.key.slice(5).replace("-", "/");
    tr.appendChild(td);
    for (const v of [d.started, d.answered, d.avgMs != null ? fmtWait(d.avgMs) : "—"]) {
      const c = document.createElement("td"); c.textContent = String(v); tr.appendChild(c);
    }
    tbl.appendChild(tr);
  }
  const trT = document.createElement("tr"); trT.className = "wk-total";
  const tdT = document.createElement("td"); tdT.textContent = t("wkTotals"); trT.appendChild(tdT);
  for (const v of [s.totals.started, s.totals.answered, s.totals.avgMs != null ? fmtWait(s.totals.avgMs) : "—"]) {
    const c = document.createElement("td"); c.textContent = String(v); trT.appendChild(c);
  }
  tbl.appendChild(trT);
  box.appendChild(tbl);
}

// N11: قوائم البث المشفرة — تُخزّن مشفرة على الجهاز (نمط rulesBlob نفسه)،
// والسجل التالف كله يبدأ نظيفًا — لا إصلاح صامت لنصف قائمة ثم بثّ على الباقي
let bcStore = { lists: [], optOut: {}, sent: {}, seq: 0 };
let bcReady = false;
let bcCur = null; // القائمة المختارة حاليًا في المحرر
function bcKey() {
  return "bcastBlob_" + (state.user ? state.user.id : "x");
}
async function bcLoad() {
  if (typeof YijBroadcast === "undefined" || typeof YijCrypto === "undefined") return;
  bcStore = YijBroadcast.newStore();
  try {
    const blob = await idbGet(bcKey());
    if (blob && blob.encrypted) {
      const pass = await rulesKeyPass();
      const key = await YijCrypto.derivePasswordKey(pass, blob.salt, blob.iterations || 600000);
      const v = await YijCrypto.decryptJson(key, blob);
      const norm = YijBroadcast.normalizeStore(v);
      if (norm) bcStore = norm;
    }
  } catch { /* تالفة = تبدأ نظيفة (درس RV-ع3) */ }
  bcReady = true;
  renderBcAll();
}
async function bcSave() {
  try {
    const pass = await rulesKeyPass();
    const saltB64 = YijCrypto.b64(crypto.getRandomValues(new Uint8Array(16)));
    const key = await YijCrypto.derivePasswordKey(pass, saltB64, 600000);
    const payload = await YijCrypto.encryptJson(key, bcStore);
    await idbPut(bcKey(), { encrypted: true, salt: saltB64, iterations: 600000, ...payload });
  } catch { /* التخزين اختياري — لا يمنع البث في الجلسة */ }
}
function renderBcLists() {
  const sel = $("bc-list");
  if (!sel || typeof YijBroadcast === "undefined") return;
  sel.innerHTML = "";
  if (!bcStore.lists.length) sel.appendChild(new Option(t("bcEmptyList"), ""));
  for (const l of bcStore.lists) sel.appendChild(new Option(l.name + " (" + l.members.length + ")", l.id));
  if (!bcStore.lists.find((l) => l.id === bcCur)) bcCur = bcStore.lists.length ? bcStore.lists[0].id : null;
  if (bcCur) sel.value = bcCur;
}
function renderBcAddSel() {
  const sel = $("bc-add-sel");
  if (!sel || typeof YijBroadcast === "undefined") return;
  sel.innerHTML = "";
  const dms = state.convs.filter((c) => c.type === "dm" && !YijBroadcast.isOptedOut(bcStore, c.id));
  if (!dms.length) sel.appendChild(new Option(t("bcNoCandidates"), ""));
  for (const c of dms) sel.appendChild(new Option(convTitle(c), String(c.id)));
}
function renderBcMembers() {
  const box = $("bc-members");
  if (!box || typeof YijBroadcast === "undefined") return;
  box.innerHTML = "";
  const list = bcStore.lists.find((l) => l.id === bcCur);
  if (!list || !list.members.length) {
    box.innerHTML = `<p class="empty">${esc(t("bcNoMembers"))}</p>`;
    updateBcPlan();
    return;
  }
  for (const m of list.members) {
    const conv = state.convs.find((c) => String(c.id) === m);
    const row = document.createElement("div");
    row.className = "dash-row bc-member";
    const b = document.createElement("b"); b.textContent = conv ? convTitle(conv) : "—";
    const opted = YijBroadcast.isOptedOut(bcStore, m);
    if (opted) {
      const oo = document.createElement("span"); oo.className = "bc-oo"; oo.textContent = "🚫 " + t("bcOptOut");
      row.appendChild(oo);
    }
    const ooBtn = document.createElement("button"); ooBtn.className = "ghost";
    ooBtn.textContent = t(opted ? "bcOptOutClear" : "bcOptOutSet");
    ooBtn.addEventListener("click", () => {
      const r = opted ? YijBroadcast.optOutClear(bcStore, m) : YijBroadcast.optOutSet(bcStore, m, Date.now());
      bcStore = r.store; bcSave(); renderBcAll();
    });
    const x = document.createElement("button"); x.className = "ghost"; x.textContent = t("catRemove");
    x.addEventListener("click", () => {
      const r = YijBroadcast.removeMember(bcStore, bcCur, m);
      bcStore = r.store; bcSave(); renderBcAll();
    });
    row.append(b, ooBtn, x);
    box.appendChild(row);
  }
  updateBcPlan();
}
// خطة البث المعروضة قبل الإرسال — العدّاد الصادق: المرسل فعلاً والمخطأ سببه
function updateBcPlan() {
  const el = $("bc-plan");
  if (!el || typeof YijBroadcast === "undefined") return;
  const plan = bcCur ? YijBroadcast.planSend(bcStore, bcCur, state.convs, Date.now()) : null;
  el.textContent = plan
    ? t("bcPlan").replace("{n}", plan.targets.length).replace("{s}", plan.skippedOptOut).replace("{m}", plan.missing)
    : "";
}
function renderBcAll() {
  renderBcLists();
  renderBcAddSel();
  renderBcMembers();
}
// ختم مظروف البث لمحادثة ليست المفتوحة — مشتق المفتاح المشترك لمفتاحها هو،
// وبنفس الحشو وAAD المسار الثابت الذي يفكه openEnvelope لدى الطرف (توافق كامل)
async function sealForConv(conv, obj) {
  const padded = YijCrypto.padToBucket(JSON.stringify(obj), YijCrypto.PADDING_BUCKETS, 0).container;
  const key = await YijCrypto.deriveShared(state.myKeys.privateKey, conv.peerPublicKey);
  const aad = conv.token
    ? "yijeeb-gw|conv:" + conv.id + "|kv:1"
    : "yijeeb-v2|conv:" + conv.id + "|snd:" + state.user.id + "|kv:1|t:text";
  return YijCrypto.encrypt(key, padded, aad);
}
$("bc-list").addEventListener("change", (e) => { bcCur = e.target.value || null; renderBcMembers(); });
$("bc-new").addEventListener("click", () => {
  if (typeof YijBroadcast === "undefined") return;
  const r = YijBroadcast.createList(bcStore, String($("bc-name").value || ""), Date.now());
  if (!r.list) return flashStatus(t("bcListCap"));
  bcStore = r.store; bcCur = r.list.id;
  $("bc-name").value = "";
  bcSave(); renderBcAll();
});
$("bc-del").addEventListener("click", () => {
  if (typeof YijBroadcast === "undefined" || !bcCur) return;
  if (!confirm(t("bcDelConfirm"))) return;
  const r = YijBroadcast.deleteList(bcStore, bcCur);
  bcStore = r.store; bcCur = null;
  bcSave(); renderBcAll();
});
$("bc-add").addEventListener("click", () => {
  if (typeof YijBroadcast === "undefined") return;
  const v = String($("bc-add-sel").value || "");
  if (!v || !bcCur) return;
  const r = YijBroadcast.addMember(bcStore, bcCur, v, Date.now());
  if (!r.added && r.reason === "cap") flashStatus(t("bcMemberCap"));
  if (!r.added && r.reason === "optout") flashStatus(t("bcOptOutBlocked"));
  bcStore = r.store; bcSave(); renderBcAll();
});
// N11: إرسال البث — موافقة صريحة بالعدّاد، ثم رسالة DM مشفرة لكل عميل في محادثته،
// بضوابط سبام الخطة حرفيًا: حد أعضاء (سقف إضافة) + حد إرسال (نافذة 20/دقيقة) + تهدئة قائمة
$("bc-send").addEventListener("click", async () => {
  if (typeof YijBroadcast === "undefined" || !bcReady) return;
  if (!state.myKeys || !state.socket || !state.socket.connected) return alert(t("keyNotReady"));
  if (!bcCur) return alert(t("bcNoTargets"));
  const text = YijBroadcast.composeText($("bc-text").value);
  if (!text) return alert(t("bcEmptyMsg"));
  const plan = YijBroadcast.planSend(bcStore, bcCur, state.convs, Date.now());
  if (!plan.targets.length) return alert(t("bcNoTargets"));
  const cd = YijBroadcast.canSend(bcStore, bcCur, Date.now());
  if (!cd.ok) return alert(t("bcCooldown").replace("{m}", Math.ceil(cd.waitMs / 60000)));
  if (!confirm(t("bcConfirm").replace("{n}", plan.targets.length))) return; // الموافقة المرتبطة بالعدّاد
  const btn = $("bc-send");
  btn.disabled = true;
  const win = [];
  let sent = 0, failed = 0, stopped = false;
  try {
    for (const conv of plan.targets) {
      const g = YijBroadcast.gateWindow(win, Date.now());
      if (!g.ok) { stopped = true; break; } // حد الإرسال بلغ — الباقي يُجّل لا يُرمى
      win.push(Date.now());
      try {
        const { ciphertext, iv } = await sealForConv(conv, YijBroadcast.bcastEnv(text) || { x: text }); // M1.4: شارة البث داخل الحاوية — يبقى النوع الخارجي نصًا
        const wire = {
          localId: newLocalId(),
          ciphertext, iv, type: "text", // النوع الخارجي ثابت نصي — الخادم لا يميز البث (zero metadata)
          ts: YijCrypto.obfuscateTs(Date.now()),
          key_version: 1,
        };
        if (conv.token) wire.tk = conv.token; else wire.conversationId = conv.id;
        await emitWithOutbox(wire);
        sent++;
      } catch { failed++; }
    }
  } finally {
    btn.disabled = false;
  }
  if (sent) {
    const r = YijBroadcast.recordSend(bcStore, bcCur, Date.now()); // تهدئة القائمة تبدأ من آخر بث ناجح
    bcStore = r.store; bcSave();
    $("bc-text").value = "";
  }
  flashStatus(stopped ? t("bcDoneRate").replace("{n}", sent)
    : failed ? t("bcDoneFail").replace("{n}", sent).replace("{f}", failed)
    : t("bcDone").replace("{n}", sent));
  renderBcAll();
});

// تدقيق التقرير الخارجي (P1/P2): سباق فتح المحادثات — عمليات fetch غير المتزامنة
// كانت تكمل بعد تبديل المحادثة وتكتب رسائل/مفاتيح المحادثة القديمة في مساحة
// الجديدة (وأخطر: activeKey يُستبدل بمفتاح محادثة أخرى). حاجز الأجيال: كل فتح
// يزيد العداد، وكل عملية قديمة تنسحب فور أول await بعدها.
let convOpenGen = 0;
async function openConversation(conv) {
  const gen = ++convOpenGen;
  const stale = () => gen !== convOpenGen;
  state.activeConv = conv;
  state.activeKey = null;
  state.ratchetReady = false;
  state.replyTo = null;
  // F7-ت22: سجل مثيلات التطبيقات للمحادثة القديمة يُمسح — تاريخ جديد يُعاد بناؤه من الصفر
  if (typeof YijWebXDC !== "undefined") YijWebXDC.clearConv(conv.id);
  $("reply-bar").classList.add("hidden");
  $("list").classList.add("hidden");
  $("tabbar").classList.add("hidden"); // G-2: داخل محادثة — شريط النوافذ مخفي
  // G-2: إخفاء بقية النوافذ إن فُتحت المحادثة من نافذة غير دردشة
  for (const el of [$("list-groups"), $("stories-view"), $("calls-view"), $("asst-panel")]) if (el) el.classList.add("hidden");
  $("chat-area").classList.remove("hidden");
  $("back").classList.remove("hidden");
  $("room-title").textContent = convTitle(conv);
  $("rotate-key").classList.toggle("hidden", conv.type === "dm");
  $("call-audio").classList.toggle("hidden", conv.type !== "dm");
  $("call-video").classList.toggle("hidden", conv.type !== "dm");
  // P0-1: رقم الأمان/QR للمحادثات الخاصة
  $("safety-btn").classList.toggle("hidden", conv.type !== "dm");
  // F4-ت27: زر نسخ الرابط — للمحادثات ذات رمز توجيه
  $("copy-link").classList.toggle("hidden", !conv.token);
  // F5-ت19: أزرار الغرفة الدائمة + لوحة طلبات الانضمام — للمضيف فقط
  const isRoomHost = conv.type !== "dm" && conv.ownerId === state.user.id;
  $("room-link-btn").classList.toggle("hidden", !isRoomHost);
  $("room-rotate-btn").classList.toggle("hidden", !isRoomHost);
  const rqBox = $("room-reqs");
  if (rqBox) { rqBox.classList.add("hidden"); rqBox.innerHTML = ""; }
  if (isRoomHost) renderRoomRequests();
  $("messages").innerHTML = "";
  $("typing").textContent = "";
  $("load-older").classList.add("hidden");
  state.hasMoreMessages = false;
  state.oldestId = null;
  $("room-avatar").classList.remove("hidden");
  // إصلاح: الأفاتار الجديد يحمل المعرف مباشرة — كان الاستبدال يترك id=null فيكسر الفتح
  const roomAvatar = makeAvatar(convTitle(conv));
  roomAvatar.id = "room-avatar";
  $("room-avatar").replaceWith(roomAvatar);

  state.socket.emit("join", { conversationId: conv.id });

  if (conv.type === "dm") {
    $("manage-group").classList.add("hidden");
    updateDmStatus();
    if (conv.peerPublicKey) {
      // KWAEN-4 (CR-003/P1-2): TOFU آلي — المفتاح يجب أن يشتق منه العنوان المعلن
      // قبل أي تأسيس. مخالف = استبدال محتمل للمفتاح ⇒ فشل مغلق مع تحذير مرئي،
      // والتحقق البشري (كلمات الأمان/QR) هو طريق العودة الوحيد.
      if (conv.peerAddress && !(await peerKeyVerified(conv.peerPublicKey, conv.peerAddress))) {
        state.ratchetEstablishFailed[conv.id] = "peer key/address mismatch (TOFU)";
        console.error("[keys] DM peer key fails address derivation — establishment blocked:", conv.id);
        try { showSecWarn("تحذير أمان: المفتاح العام للطرف لا يشتق منه عنوانه المعلن. لن يُؤسس التشفير لهذه المحادثة حتى التحقق البشري (كلمات الأمان/QR) وتحديث المفتاح."); } catch { /* */ }
      } else {
        state.activeKey = await YijCrypto.deriveShared(state.myKeys.privateKey, conv.peerPublicKey);
        // WS-3.4: تجهيز خيط الرتشة المحلي — الإرسال عبر الرتشة إن نجح، وإلا مسار ثابت
        state.ratchetReady = await ensureRatchetThreads(conv);
        // WS-X: كشف تغيّر مفتاح الطرف — بصمة الأمان صارت مختلفة عما سبق
        // (نفس نموذج Signal: تحقق يدوي + تنبيه صريح عند التغيّر)
        try {
          const pkKey = "yijeeb-pk-" + conv.id;
          const seen = localStorage.getItem(pkKey);
          if (seen && seen !== conv.peerPublicKey) {
            $("status").textContent = t("keyChanged");
            console.warn("[security] peer identity key changed for conversation", conv.id);
          }
          localStorage.setItem(pkKey, conv.peerPublicKey);
        } catch { /* تخزين اختياري */ }
      }
    }
    window.__ready.key = !!state.activeKey;
    window.__ready.conv = true;
  } else {
    $("status").textContent = t("membersCount", conv.members);
    await ensureGroupKey(conv);
    // F4-ت4: خريطة الأعضاء لعرض المرسل — الاسم يأتي من الحمولة المشفرة لا من الطريق
    try {
      const { members } = await api(`/api/conversations/${conv.id}/members`);
      if (stale()) return;
      state.membersMap[conv.id] = {};
      for (const u of members || []) state.membersMap[conv.id][u.id] = u.username;
      // المرحلة 3 (تقييم): زر الإدارة للمشرف/المالك + علاج مفاتيح متأخرين
      const meAdmin = (members || []).find((m) => m.id === state.user.id);
      $("manage-group").classList.toggle("hidden", !(meAdmin && ["owner", "admin"].includes(meAdmin.role)));
      healGroupKeys(conv).catch(() => {});
      // الجولة البحثية (MLS/Sender-Keys): تدوير مضمون عند تغيّر العضوية — العلم الخادمي
      // يجعل أول مشرف يفتح المحادثة يلف إصدارًا جديدًا حتى بلا مشرف متصل لحظة التغيّر
      try {
        const st = await api(`/api/conversations/${conv.id}/key-state`);
        if (st.rotation_pending && meAdmin && ["owner", "admin"].includes(meAdmin.role)) {
          await rotateGroupKey(conv);
          flashStatus(t("keyUpdated"));
        }
      } catch { /* 409 سبقنا مشرف آخر — المحاولة التالية عند الفتح */ }
    } catch { state.membersMap[conv.id] = {}; $("manage-group").classList.add("hidden"); }
  }

  const data = await api(`/api/conversations/${conv.id}/messages`);
  if (stale()) return;
  state.hasMoreMessages = !!data.hasMore;
  state.oldestId = data.messages.length ? data.messages[0].id : null;
  $("load-older").classList.toggle("hidden", !state.hasMoreMessages);
  for (const m of data.messages) {
    // KWAEN-4 (FE-001): حارس نشاط بعد كل await — فتح محادثة بسجل كبير ثم التبديل الفوري
    // كان يرسم صفوف المحادثة القديمة في عرض الجديدة (openEnvelope يقرأ activeConv داخليًا)
    if (state.activeConv !== conv) return;
    const env = await openEnvelope(m);
    if (state.activeConv !== conv) return;
    renderEnvelope(m, env);
  }
  if (stale()) return;
  markRead();
  updateOrderRemindBar(); // N4: تذكير الطلب المتأخر يفحص بعد تحميل التاريخ
  $("msg-input").focus();
}

// P0-5: تحميل صفحة أقدم من السجل (ترقيم مؤشري)
async function loadOlder() {
  const conv = state.activeConv;
  if (!conv || !state.hasMoreMessages || state.oldestId == null) return;
  const btn = $("load-older");
  btn.disabled = true;
  try {
    const data = await api(`/api/conversations/${conv.id}/messages?before=${state.oldestId}`);
    const box = $("messages");
    const prevHeight = box.scrollHeight;
    const older = data.messages || [];
    // prepend بترتيب عكسي حتى تبقى الرسائل مرتبة زمنيًا
    for (const m of [...older].reverse()) {
      // KWAEN-4 (FE-001): نفس حارس النشاط — باكفيل أقدم قد يعود بعد تبديل المحادثة
      if (state.activeConv !== conv) return;
      const env = await openEnvelope(m);
      if (state.activeConv !== conv) return;
      renderEnvelope(m, env, true);
    }
    state.hasMoreMessages = !!data.hasMore;
    state.oldestId = older.length ? older[0].id : null;
    btn.classList.toggle("hidden", !state.hasMoreMessages);
    box.scrollTop = box.scrollTop + (box.scrollHeight - prevHeight);
  } catch (e) {
    $("typing").textContent = t("connErr");
  } finally {
    btn.disabled = false;
  }
}
$("load-older").addEventListener("click", loadOlder);

function markRead() {
  const msgs = $("messages").querySelectorAll(".msg");
  const last = msgs.length ? Number(msgs[msgs.length - 1].dataset.mid) : 0;
  if (last) state.socket.emit("read", { conversationId: state.activeConv.id, messageId: last });
  const conv = state.convs.find((c) => c.id === state.activeConv.id);
  if (conv) conv.unread = 0;
}

// ===== درس المراجعة 2026-12-16 (مفاتيح المجموعات): كاش محلي بالإصدار =====
// من غاب عن تدويرين وهو غير متصل كان يفقد الملفوف الوسطي بلا رجعة (upsert يطمسه)،
// والآن: الخادم يحفظ الإصدارات append-only، والعميل يكاشها بالإصدار على الجهاز،
// فتُفك رسالة كل إصدار بمفتاح إصدارها. الملفوفات (المغلّفة بمفتاحي العام) هي
// المخزَّنة — لا مفتاح صريح في التخزين.
function gkvLoad(convId) {
  try {
    const arr = JSON.parse(localStorage.getItem("yijeeb-gkv-" + convId) || "[]");
    return Array.isArray(arr) ? arr : [];
  } catch { return []; }
}
function gkvSave(convId, arr) {
  try {
    // append-only حتمي: فرز بالإصدار، إزالة التكرار، سقف 50 إصدارًا (الأحدث بقاء)
    const seen = new Set();
    const out = [];
    for (const v of arr.slice().sort((a, b) => (a && a.keyVersion || 0) - (b && b.keyVersion || 0))) {
      if (!v || !Number.isInteger(v.keyVersion) || v.keyVersion < 1 || seen.has(v.keyVersion)) continue;
      if (typeof v.wrapped_key !== "string" || !v.wrapped_key || typeof v.iv !== "string" || !v.iv) continue;
      seen.add(v.keyVersion);
      out.push({ keyVersion: v.keyVersion, wrapped_key: v.wrapped_key, iv: v.iv, owner_public_key: v.owner_public_key || null });
    }
    localStorage.setItem("yijeeb-gkv-" + convId, JSON.stringify(out.slice(-50)));
  } catch { /* تخزين اختياري */ }
}
function gkvSyncCache(convId, versions) {
  const arr = gkvLoad(convId);
  for (const v of versions || []) arr.push(v);
  gkvSave(convId, arr);
}
// مزامنة فائض الإصدارات من الخادم (append-only) — مرة لكل محادثة في الجلسة
async function gkvFetchMissed(conv) {
  if (!conv || conv.type === "dm" || state.gkvFetched.has(conv.id)) return;
  state.gkvFetched.add(conv.id);
  try {
    const have = gkvLoad(conv.id).map((v) => v.keyVersion);
    const since = have.length ? Math.max(...have) : 0;
    const data = await api(`/api/conversations/${conv.id}/group-key/versions?since=${since}`);
    if (Array.isArray(data.versions)) gkvSyncCache(conv.id, data.versions);
  } catch { /* الجلب اختياري — الكاش المحلي قد يكفي */ }
}
// مفتاح فك رسالة بمفتاح إصدارها: الحالي من الذاكرة، والسابق من الكاش المحلي
// (فك الملفوف عند الحاجة) — والغائب يُجلَب من الخادم ثم يُفك؛ الفشل سلبي مُكاش
async function keyForMessage(conv, keyVersion) {
  const v = Number.isInteger(keyVersion) && keyVersion > 0 ? keyVersion : 1;
  if (!conv || conv.type === "dm" || v === (state.activeKeyVersion || 1)) return state.activeKey;
  const ck = conv.id + ":" + v;
  if (state.keyCache.has(ck)) return state.keyCache.get(ck);
  if (!state.myKeys) return null;
  const have = new Set(gkvLoad(conv.id).map((x) => x.keyVersion));
  if (!have.has(v)) await gkvFetchMissed(conv);
  const entry = gkvLoad(conv.id).find((x) => x.keyVersion === v);
  if (!entry || !entry.owner_public_key) { state.keyCache.set(ck, null); return null; }
  try {
    const aad = YijCrypto.groupKeyAAD(conv.id, v, entry.owner_public_key, state.myKeys.publicKey);
    const key = await YijCrypto.unwrapGroupKey(entry, state.myKeys.privateKey, entry.owner_public_key, aad);
    state.keyCache.set(ck, key);
    return key;
  } catch { state.keyCache.set(ck, null); return null; }
}

async function ensureGroupKey(conv) {
  if (state.activeKey) return;
  try {
    const payload = await api(`/api/conversations/${conv.id}/group-key`);
    if (!payload.wrapped_key) return;
    const aad = YijCrypto.groupKeyAAD(conv.id, payload.key_version, payload.owner_public_key, state.myKeys.publicKey);
    state.activeKey = await YijCrypto.unwrapGroupKey(payload, state.myKeys.privateKey, payload.owner_public_key, aad);
    state.activeKeyVersion = payload.key_version;
    // درس المراجعة 2026-12-16: عند الفتح تُزامن كاش الإصدارات — ما فاتني أثناء
    // الانقطاع يُجلَب دفعة واحدة فلا يفقد تاريخ نافذة التدوير الوسطى
    await gkvFetchMissed(conv).catch(() => {});
  } catch (e) { console.error("unwrap failed:", e); }
}

// ===== RENDER =====
function renderEnvelope(m, env, prepend = false) {
  // مضاد التكرار النهائي (نقطة تحكم واحدة): رسالة الخادم نفسها لا تُرسم مرتين
  // مهما تعددت المسارات المتزامنة — باكفيل تزايدي يتقاطع مع تسليم حي، حلقتا
  // باكفيل متزامنتان عند إعادة الاتصال، أو إعادة بناء تتزامن مع حدث حي.
  // المطابقة بمعرف الخادم (data-mid) — التحديثات (تعديل/حذف/حالة) تمر عبر
  // استعلامات DOM مباشرة فلا تتأثر، والرسائل بلا معرف (صدى محلي) تتجاوز الحارس.
  if (m && m.id && document.querySelector(`#messages [data-mid="${m.id}"]`)) return;
  if (!env) { appendLocked(m, prepend); return; }
  // F7-ت22: بطاقة تطبيق مصغّر للجذري — والتحديثات تُبتلع صامتًا (لا فقاعات) وتُمرر للإطار
  if (typeof YijWebXDC !== "undefined" && YijWebXDC.isAppEnv(env)) {
    if (YijWebXDC.ingest(state.activeConv?.id, env, m.id) === "card") appendAppCard(m, env, prepend);
    return;
  }
  // N7: تفاعل — لا فقاعة؛ يُغذّى للسجل المحلي وتُحدّث رقائق الرسالة الهدف
  if (env.k === "react" && typeof YijReactions !== "undefined" && YijReactions.isReactEnv(env)) {
    reactFeed(m, env);
    return;
  }
  // N2: بطاقة الطلب — الحمولة داخل الحاوية المشفرة، والتغذية للسجل المحلي هنا فقط
  // جولة 2026-12 (RV-ع3): مظروف مشوّه {k:"order"} من طرف غريب لا يكسر الرندر —
  // كان env.o.sid يُلاصق دون تحقق فيرمي TypeError داخل معالج الرسائل ويتوقف كل ما بعده
  if (env.k === "order" && typeof YijMerchant !== "undefined" && YijMerchant.isOrderEnv(env)) {
    appendOrderCard(m, env, prepend);
    mLedgerFeed(m, env, m.senderId === state.user.id);
    return;
  }
  // N1: بطاقة الكتالوج — الحمولة داخل الحاوية المشفرة، والسجل المحلي هنا فقط
  // (نفس تحصين RV-ع3: مظروف مشوّه لا يكسر الرندر — المدقق يرفض الشكل الغريب)
  if (env.k === "catalog" && typeof YijCatalog !== "undefined" && YijCatalog.isCatalogEnv(env)) {
    appendCatalogCard(m, env, prepend);
    catalogFeed(m, env);
    return;
  }
  // M1.4: رسالة بث — النص داخل الحاوية بشارة معروفة، وخيار الإيقاف من داخل الرسالة
  // نفسها (العميل القديم يرى النص عبر مسار appendText الاحتياطي — توافق ثنائي الاتجاه)
  if (env.k === "bcast" && typeof YijBroadcast !== "undefined" && YijBroadcast.isBcastEnv(env)) {
    gidxFeed(m, "text", env.x);
    appendBcast(m, env, prepend);
    return;
  }
  // M1.4: طلب إيقاف وصل عبر القناة المشفرة نفسها — سجل الإيقاف الموحد يُطبق فورًا
  if (env.k === "bstop" && typeof YijBroadcast !== "undefined" && YijBroadcast.isStopEnv(env)) {
    bcStopFeed(m);
    return;
  }
  if (env.k === "voice") {
    appendVoice(m, env, prepend);
    // N8/N9: التفريغ المحلي إن وُجد يغذي الفهرس الموحد
    const tr = (typeof YijVSearch !== "undefined" && state.activeConv)
      ? YijVSearch.transcriptGet(trStore, state.activeConv.id, m.id) : null;
    if (tr) gidxFeed(m, "voice", tr.t);
    return;
  }
  if (env.k === "file") {
    appendFile(m, env, prepend);
    gidxFeed(m, "file", env.filename); // N9: أسماء الملفات مفهرسة
    return;
  }
  // W5-ب: ملصق تراثي معماري يُرسم محليًا على Canvas 512×512 (فئة 1 — الحاوية المشفرة)
  // والملصق المشوه لا يكسر الرندر — المدقق يرفضه فيسقط للمسار النصي الاحتياطي
  if (env.k === "sticker" && typeof YijSticker !== "undefined" && YijSticker.isStickerEnv(env)) {
    appendSticker(m, env, prepend);
    return;
  }
  // W5-ب: استطلاع أصيل — السؤال والخيارات داخل الحاوية المشفرة، والتصويت لاحقًا
  // في موجة الواجهة (isPollEnv يرفض المشوه بدل استثناء يكسر معالج الرسائل)
  if (env.k === "poll" && typeof YijChatBasics !== "undefined" && YijChatBasics.isPollEnv(env)) {
    appendPollCard(m, env, prepend);
    return;
  }
  // W5-ب: عرض مرة واحدة — زر كشف محلي مع استهلاك وحيد (نص) / نمط محمي موثق (وسيط)
  if (env.k === "vo" && typeof YijChatBasics !== "undefined" && YijChatBasics.isVoEnv(env)) {
    appendViewOnce(m, env, prepend);
    return;
  }
  // W5-ب: تثبيت رسالة وتصويتها إشارتا حالة لا فقاعة رسالة — كلاهما مؤجلان لموجة
  // الواجهة؛ الفرعان المدققان يمنعان سقوطهما كفقاعة نص فارغة على العميل الحالي
  if (env.k === "pin" && typeof YijChatBasics !== "undefined" && YijChatBasics.isPinEnv(env)) return;
  if (env.k === "vote" && typeof YijChatBasics !== "undefined" && YijChatBasics.isVoteEnv(env)) return;
  // N9: النصوص تفهرس محليًا — فقط ما هو نص صريح
  if (typeof env.x === "string" && env.x.trim()) gidxFeed(m, "text", env.x);
  appendText(m, env, prepend);
}

function addQuote(div, env) {
  if (!env.r) return;
  const q = document.createElement("div");
  q.className = "quote";
  const b = document.createElement("b"); b.textContent = env.r.n;
  const s = document.createElement("span"); s.textContent = env.r.p || "";
  q.append(b, s);
  div.appendChild(q);
  div.addEventListener("click", (e) => {
    if (e.target.closest("a,button")) return;
    const target = document.querySelector(`[data-mid="${env.r.id}"]`);
    if (target) {
      target.scrollIntoView({ behavior: "smooth", block: "center" });
      target.style.transition = "box-shadow .3s";
      target.style.boxShadow = "0 0 0 2px var(--mint)";
      setTimeout(() => (target.style.boxShadow = ""), 1200);
    }
  });
}

function appendLocked(m, prepend = false) {
  const div = document.createElement("div");
  const mine = m.senderId === state.user.id;
  div.className = "msg " + (mine ? "mine" : "other");
  div.dataset.mid = m.id;
  const span = document.createElement("span"); span.className = "text"; span.textContent = "🔒";
  const small = document.createElement("small"); small.textContent = fmtTime(m.time);
  div.append(span, small);
  if (prepend) $("messages").prepend(div); else $("messages").appendChild(div);
  if (!prepend) $("messages").scrollTop = $("messages").scrollHeight;
}

function appendText(m, env, prepend = false) {
  const mine = m.senderId === state.user.id;
  const div = document.createElement("div");
  div.className = "msg " + (mine ? "mine" : "other");
  div.dataset.mid = m.id;
  if (!mine) {
    const who = document.createElement("div"); who.className = "who"; who.textContent = m.senderName;
    div.appendChild(who);
  }
  addQuote(div, env);
  const span = document.createElement("span"); span.className = "text"; span.textContent = env.x || "";
  // F4-ت6: التمييز/التجاهل — قواعد محلية خالصة، لا تعبر الخادم
  if (!mine && typeof YijLocalRules !== "undefined" && rulesLoaded) {
    const hitIgnore = YijLocalRules.matchKeyword(env.x || "", rulesState.ignores);
    const userIgn = YijLocalRules.isUserIgnored(m.senderId, m.senderName, rulesState.ignores && rulesState.ignoreUsers);
    if (hitIgnore || userIgn) {
      const mute = document.createElement("span");
      mute.className = "text muted-msg";
      mute.textContent = t("mutedMsg");
      mute.style.cursor = "pointer"; mute.style.opacity = "0.55";
      let revealed = false;
      mute.addEventListener("click", () => {
        revealed = !revealed;
        if (revealed) { mute.replaceWith(span); div.classList.add("muted-revealed"); }
        else { span.replaceWith(mute); }
      });
      span.replaceWith(mute);
    } else {
      const hitMention = YijLocalRules.matchKeyword(env.x || "", rulesState.mentions);
      if (hitMention) span.classList.add("mention-hit");
    }
  }
  const small = document.createElement("small");
  small.textContent = fmtTime(m.time) + (m.edited_at ? " • " + t("edited") : "") + (mine ? " ✓" : "");
  div.append(span, small);
  if (mine) {
    div.addEventListener("contextmenu", (e) => { e.preventDefault(); showMsgMenu(m, env, div); });
  } else {
    div.addEventListener("contextmenu", (e) => { e.preventDefault(); showReplyMenu(m, env); });
  }
  if (prepend) $("messages").prepend(div); else $("messages").appendChild(div);
  if (!prepend) $("messages").scrollTop = $("messages").scrollHeight;
  appendReactRow(div, m); // N7: رقائق التفاعل إن وُجدت
}

// M1.4: بطاقة البث — النص نفسه يُرى بشارة «إعلان»، وخيار الإيقاف داخل الرسالة نفسها
// للطرف المستلم في DM حصرًا — الضغطة ترسل {k:"bstop"} عبر القناة المشفرة نفسها
// (النوع الخارجي نص ثابت — الخادم لا يميز البث ولا طلب الإيقاف، صفر ميتاداتا)
function appendBcast(m, env, prepend = false) {
  const mine = m.senderId === state.user.id;
  const div = document.createElement("div");
  div.className = "msg " + (mine ? "mine" : "other") + " bcast";
  div.dataset.mid = m.id;
  if (!mine) {
    const who = document.createElement("div"); who.className = "who"; who.textContent = m.senderName;
    div.appendChild(who);
  }
  const tag = document.createElement("span"); tag.className = "bc-tag"; tag.textContent = t("bcTag");
  const span = document.createElement("span"); span.className = "text"; span.textContent = env.x;
  const small = document.createElement("small"); small.textContent = fmtTime(m.time) + (mine ? " ✓" : "");
  div.append(tag, span, small);
  const conv = state.activeConv;
  if (!mine && conv && conv.type === "dm") {
    const stopBtn = document.createElement("button");
    stopBtn.className = "ghost bc-stop";
    stopBtn.textContent = t("bcStopAsk");
    stopBtn.addEventListener("click", async () => {
      // الموافقة المرتبطة بالضغطة نفسها — لا إيقاف صامت أبداً
      if (!confirm(t("bcStopConfirm"))) return;
      stopBtn.disabled = true;
      try {
        const sealedEnv = await sealEnvelope(YijBroadcast.stopEnv());
        if (!sealedEnv) return; // تدقيق التقرير الخارجي: فشل حفظ حالة الرتشة — الإرسال ممنوع
        const { ciphertext, iv } = sealedEnv;
        const wire = {
          localId: newLocalId(),
          ciphertext, iv, type: "text", // الخادم لا يميز طلب الإيقاف — صفر ميتاداتا
          ts: YijCrypto.obfuscateTs(Date.now()),
          key_version: 1,
        };
        if (conv.token) wire.tk = conv.token; else wire.conversationId = conv.id;
        await emitWithOutbox(wire);
        stopBtn.textContent = "✓";
        flashStatus(t("bcStopSent"));
      } catch {
        // فشل الإرسال لا يفقد الخيار — الزر يعود متاحًا ليعاود المحاولة
        stopBtn.disabled = false;
        stopBtn.textContent = t("bcStopAsk");
      }
    });
    div.appendChild(stopBtn);
  }
  if (prepend) $("messages").prepend(div); else $("messages").appendChild(div);
  if (!prepend) $("messages").scrollTop = $("messages").scrollHeight;
}

// M1.4: طلب إيقاف وصل من المستلم — يُطبق على سجل الإيقاف الموحد فورًا بلا أي إجراء
// يدوي: يُستثنى من البث القادم ويُمنع إعادة إدراجه، ويبقى في القائمة بعلامة 🚫 بلا محو صامت
function bcStopFeed(m) {
  if (typeof YijBroadcast === "undefined" || !bcReady) return;
  if (m.senderId === state.user.id) return; // صدى رسالتي لا يوقفني — المصدر الطرف الآخر حصرًا
  const conv = state.convs.find((c) => c && String(c.id) === String(m._convId));
  if (!conv || conv.type !== "dm") return; // الإيقاف دلالته في DM حصرًا
  const r = YijBroadcast.applyStopRequest(bcStore, conv.id, Date.now());
  if (!r.changed) return;
  bcStore = r.store;
  bcSave();
  renderBcAll();
  flashStatus(t("bcStopGot").replace("{n}", m.senderName || ""));
}

// رقائق التفاعل تحت فقاعة الرسالة — تعاد قراءتها من السجل المحلي وقت الرندر
function appendReactRow(div, m) {
  if (!div || !m || m.id == null) return;
  renderReactChips(m.id);
}

// ===== W5-ب: ملصقات/استطلاعات/عرض-مرة-واحدة — رندر داخل الحاوية المشفرة =====

// خريطة استهلاك vo لكل محادثة — محلية حصرًا (localStorage)، قائمة مفاتيح فقط
function voConsumedGet(convId) {
  try {
    const raw = localStorage.getItem("yij-vo-" + String(convId || ""));
    if (!raw) return Object.create(null);
    const arr = JSON.parse(raw);
    if (!Array.isArray(arr)) return Object.create(null);
    const map = Object.create(null);
    for (const x of arr) if (typeof x === "string") map[x] = true;
    return map;
  } catch { return Object.create(null); }
}
function voConsumedSet(convId, map) {
  try { localStorage.setItem("yij-vo-" + String(convId || ""), JSON.stringify(Object.keys(map))); } catch { /* تخزين محلي فقط */ }
}

// W5-ب: ملصق تراثي — Canvas محلي 512×512 بخطوط المستودع (صفر طلبات خارجية)
function appendSticker(m, env, prepend = false) {
  const mine = m.senderId === state.user.id;
  const div = document.createElement("div");
  div.className = "msg " + (mine ? "mine" : "other") + " sticker-msg";
  div.dataset.mid = m.id;
  if (!mine) {
    const who = document.createElement("div"); who.className = "who"; who.textContent = m.senderName;
    div.appendChild(who);
  }
  const canvas = document.createElement("canvas");
  canvas.className = "sticker-canvas";
  canvas.width = 512;
  canvas.height = 512;
  canvas.setAttribute("role", "img");
  canvas.setAttribute("aria-label", (env.s && env.s.t ? env.s.t : t("stickerA11y")));
  YijSticker.renderToCanvas(canvas, env);
  const small = document.createElement("small");
  small.textContent = fmtTime(m.time) + (mine ? " ✓" : "");
  div.append(canvas, small);
  if (prepend) $("messages").prepend(div); else $("messages").appendChild(div);
  if (!prepend) $("messages").scrollTop = $("messages").scrollHeight;
  appendReactRow(div, m);
}

// W5-ب: استطلاع أصيل — عرض السؤال والخيارات؛ التصويت التفاعلي موجة واجهة لاحقة
function appendPollCard(m, env, prepend = false) {
  const mine = m.senderId === state.user.id;
  const div = document.createElement("div");
  div.className = "msg " + (mine ? "mine" : "other") + " poll-msg";
  div.dataset.mid = m.id;
  if (!mine) {
    const who = document.createElement("div"); who.className = "who"; who.textContent = m.senderName;
    div.appendChild(who);
  }
  const q = document.createElement("strong"); q.className = "poll-q"; q.textContent = env.o.q;
  const ul = document.createElement("ul"); ul.className = "poll-opts";
  const opts = Array.isArray(env.o.opts) ? env.o.opts.slice(0, 8) : [];
  for (let i = 0; i < opts.length; i++) {
    const li = document.createElement("li");
    li.textContent = String(opts[i]);
    ul.appendChild(li);
  }
  const small = document.createElement("small");
  small.textContent = fmtTime(m.time) + (mine ? " ✓" : "");
  div.append(q, ul, small);
  if (prepend) $("messages").prepend(div); else $("messages").appendChild(div);
  if (!prepend) $("messages").scrollTop = $("messages").scrollHeight;
  appendReactRow(div, m);
}

// W5-ب: عرض مرة واحدة — فحص الاستهلاك المحلي بلا إفساد الخريطة، والكشف
// الفعلي (نص) أو النمط الموثق (وسيط يتطلب مسار الوسائط الكامل) عند الضغطة حصرًا
function appendViewOnce(m, env, prepend = false) {
  const mine = m.senderId === state.user.id;
  const div = document.createElement("div");
  div.className = "msg " + (mine ? "mine" : "other") + " vo-msg";
  div.dataset.mid = m.id;
  if (!mine) {
    const who = document.createElement("div"); who.className = "who"; who.textContent = m.senderName;
    div.appendChild(who);
  }
  const o = env.o;
  const convId = state.activeConv ? state.activeConv.id : "";
  const already = YijChatBasics.consumeViewOnce(voConsumedGet(convId), o.id);
  const small = document.createElement("small");
  small.textContent = fmtTime(m.time) + (mine ? " ✓" : "");
  const reveal = () => {
    const c = YijChatBasics.consumeViewOnce(voConsumedGet(convId), o.id);
    if (!c.allowed) return;
    voConsumedSet(convId, c.map);
    const span = document.createElement("span");
    span.className = "text";
    span.textContent = o.ty === "text" ? String(o.v || "") : t("voMediaPending");
    // W6-01 (مراجعة 2026-12-21): محتوى «عرض مرة واحدة» لا يُفهرس في البحث المحلي
    // الدائم — كان النص المكشوف يبقى في gidx بعد استهلاك الرسالة بما يناقض
    // معنى الميزة نفسها (خصوصية). البحث عن هذا النص يعود بصفر كما يجب.
    return span;
  };
  if (!already.allowed) {
    const done = document.createElement("span");
    done.className = "text vo-done";
    done.textContent = t("viewOnceDone");
    div.append(done, small);
  } else {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "ghost vo-btn";
    btn.textContent = t("viewOnceBtn");
    btn.addEventListener("click", () => {
      const span = reveal();
      if (span) btn.replaceWith(span);
      else btn.disabled = true;
    });
    div.append(btn, small);
  }
  if (prepend) $("messages").prepend(div); else $("messages").appendChild(div);
  if (!prepend) $("messages").scrollTop = $("messages").scrollHeight;
  appendReactRow(div, m);
}

function appendFile(m, env, prepend = false) {
  const mine = m.senderId === state.user.id;
  const div = document.createElement("div");
  div.className = "msg " + (mine ? "mine" : "other");
  div.dataset.mid = m.id;
  if (!mine) {
    const who = document.createElement("div"); who.className = "who"; who.textContent = m.senderName;
    div.appendChild(who);
  }
  addQuote(div, env);
  const att = document.createElement("div");
  att.className = "attachment";
  att.innerHTML = `<div class="file-card"><span class="f-ico">⏳</span><div class="meta"><b></b><small>${esc(t("downloading"))}</small></div></div>`;
  att.querySelector("b").textContent = env.filename;
  const small = document.createElement("small"); small.textContent = fmtTime(m.time) + (mine ? " ✓" : "");
  div.append(att, small);
  if (prepend) $("messages").prepend(div); else $("messages").appendChild(div);
  if (!prepend) $("messages").scrollTop = $("messages").scrollHeight;
  appendReactRow(div, m); // N7: رقائق التفاعل إن وُجدت

  loadAttachment(env, att, null, m.key_version).catch(() => {
    att.innerHTML = `<div class="file-card"><span class="f-ico">❌</span><div class="meta"><b></b><small>${esc(t("fileFailed"))}</small></div></div>`;
    att.querySelector("b").textContent = env.filename;
  });
}

function appendVoice(m, env, prepend = false) {
  const mine = m.senderId === state.user.id;
  const div = document.createElement("div");
  div.className = "msg " + (mine ? "mine" : "other");
  div.dataset.mid = m.id;
  if (!mine) {
    const who = document.createElement("div"); who.className = "who"; who.textContent = m.senderName;
    div.appendChild(who);
  }
  addQuote(div, env);
  const row = document.createElement("div"); row.className = "voice-row";
  const play = document.createElement("button"); play.className = "play-btn"; play.textContent = "▶";
  const wave = document.createElement("div"); wave.className = "v-wave";
  let seed = m.id * 7919 + 13;
  for (let i = 0; i < 20; i++) {
    const bar = document.createElement("i");
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    bar.style.height = (5 + (seed % 15)) + "px";
    wave.appendChild(bar);
  }
  const dur = document.createElement("span"); dur.className = "v-dur"; dur.textContent = YijUtil.fmtDur(env.dur || 0);
  // N8: زر التفريغ المحلي — الجهاز حصرًا، لا مسار سحابي في الكود إطلاقًا (قاعدة الخطة الثالثة)
  const trBtn = document.createElement("button");
  trBtn.className = "tr-btn";
  trBtn.title = t("trBtn");
  trBtn.textContent = "📝";
  row.append(play, wave, dur, trBtn);
  const small = document.createElement("small"); small.textContent = fmtTime(m.time) + (mine ? " ✓" : "");
  div.append(row, small);
  // N8: تفريغ محفوظ مسبقًا يُعرض فورًا — ويغذي الفهرس الموحد هنا أيضًا
  const existing = (typeof YijVSearch !== "undefined" && state.activeConv)
    ? YijVSearch.transcriptGet(trStore, state.activeConv.id, m.id) : null;
  if (existing) {
    const tr = document.createElement("div");
    tr.className = "transcript";
    tr.textContent = "📝 " + existing.t;
    div.insertBefore(tr, small);
    gidxFeed(m, "voice", existing.t);
  }
  if (prepend) $("messages").prepend(div); else $("messages").appendChild(div);
  if (!prepend) $("messages").scrollTop = $("messages").scrollHeight;
  appendReactRow(div, m); // N7: رقائق التفاعل إن وُجدت

  // نقطت وصل نموذج الجهاز: window.YijAsr.transcribe(buffer) إن وُجد؛ وإلا تفريغ يدوي
  // محلي (إملاء المستخدم على جهازه) — المساران بلا أي نداء شبكة، والمصدر صريح في السجل
  let audioData = null;
  trBtn.addEventListener("click", async () => {
    if (typeof YijVSearch === "undefined" || !state.activeConv) return;
    let text = null;
    let src = "manual";
    if (window.YijAsr && typeof window.YijAsr.transcribe === "function" && audioData) {
      try {
        trBtn.textContent = "⏳";
        // M1.3: وسيط تقدم اختياري (0..1) — الموفر القديم يتجاهله بأمان والوحدة المحلية تشير به
        const out = await window.YijAsr.transcribe(audioData, (p) => {
          trBtn.textContent = (typeof p === "number" && p > 0 && p < 1) ? "⏳ " + Math.round(p * 100) + "%" : "⏳";
        });
        if (typeof out === "string" && out.trim()) { text = out.trim(); src = "device"; }
      } catch { /* يسقط للتفريغ اليدوي */ }
    }
    if (text == null) {
      const typed = prompt(t("trManualPrompt"), "");
      if (typed == null) { trBtn.textContent = "📝"; return; } // ألغى المستخدم
      if (!typed.trim()) { alert(t("trEmpty")); trBtn.textContent = "📝"; return; }
      text = typed.trim().slice(0, YijVSearch.TEXT_MAX);
    }
    YijVSearch.transcriptAdd(trStore, {
      convId: state.activeConv.id, mid: m.id, t: text, ts: Date.now(), src,
    });
    trSave();
    gidxFeed(m, "voice", text);
    let tr = div.querySelector(".transcript");
    if (!tr) {
      tr = document.createElement("div");
      tr.className = "transcript";
      div.insertBefore(tr, small);
    }
    tr.textContent = "📝 " + text;
    trBtn.textContent = "✓";
  });

  loadAttachment(env, null, (audioBuf) => {
    audioData = audioBuf; // N8: متاح لنموذج الجهاز عند التفريغ الفعلي فقط — لا يُرسل أبدًا
    const blob = new Blob([audioBuf], { type: env.mime || "audio/webm" });
    const url = URL.createObjectURL(blob);
    const audio = new Audio(url);
    let playing = false;
    play.onclick = () => {
      if (playing) { audio.pause(); play.textContent = "▶"; playing = false; return; }
      audio.play(); play.textContent = "⏸"; playing = true;
    };
    audio.onended = () => { play.textContent = "▶"; playing = false; };
    audio.onerror = () => { play.textContent = "✕"; play.disabled = true; };
  }, m.key_version).catch(() => {
    // جولة 2026-12 (RV-ع11): فشل جلب الصوتية كان unhandled rejection وزر التشغيل يظل ميتًا
    play.textContent = "✕"; play.disabled = true;
  });
}

// F7-ت22: بطاقة تطبيق مصغّر — رأس بأيقونة/اسم + iframe sandbox (allow-scripts فقط)
// بلا أصل خاص (opaque origin) فلا يلمس تخزين الصفحة ولا شبكتها، والاتصال postMessage فقط
function appendAppCard(m, env, prepend = false) {
  const mine = m.senderId === state.user.id;
  const div = document.createElement("div");
  div.className = "msg " + (mine ? "mine" : "other");
  div.dataset.mid = m.id;
  if (!mine) {
    const who = document.createElement("div"); who.className = "who"; who.textContent = m.senderName;
    div.appendChild(who);
  }
  const app = YijWebXDC.APPS[env.a];
  const titleKey = APP_TITLES[env.a] || env.a;
  const card = document.createElement("div"); card.className = "app-card";
  const head = document.createElement("div"); head.className = "app-head";
  if (app.permissions) head.title = t("xdcPerms") + " " + app.permissions.join(" · ");
  const ico = document.createElement("span"); ico.textContent = app.icon;
  const ttl = document.createElement("b"); ttl.textContent = t(titleKey);
  head.append(ico, ttl);
  const frame = document.createElement("iframe");
  frame.className = "app-frame";
  frame.setAttribute("sandbox", "allow-scripts");
  frame.setAttribute("title", t(titleKey));
  frame.src = app.src;
  card.append(head, frame);
  const small = document.createElement("small"); small.textContent = fmtTime(m.time) + (mine ? " ✓" : "");
  div.append(card, small);
  if (prepend) $("messages").prepend(div); else $("messages").appendChild(div);
  if (!prepend) $("messages").scrollTop = $("messages").scrollHeight;
  // تسجيل الإطار لدى المضيف — الجسر يعلن جاهزيته بنفسه فتعاد التهيئة والتحديثات المخزنة
  if (state.activeConv) YijWebXDC.attach(state.activeConv.id, env, frame.contentWindow);
}

async function loadAttachment(env, container, onBuf, keyVersion) {
  // تدقيق التقرير الخارجي (P2): تثبيت سياق المحادثة والمفتاح عند بدء العملية —
  // كانت القراءة من state.activeKey/activeConv بعد انتظار الشبكة فتفك مرفق
  // محادثة قديمة بمفتاح المحادثة الجديدة عند التبديل أثناء التنزيل.
  const convCtx = state.activeConv;
  const keyCtx = state.activeKey;
  // YJ-11 (مراجعة 2026-12-17): هذا مسار fetch مباشر لا يمرّ بـapi() — تجديد استباقي
  // قبل الاستخدام يحمي التبويب العائد من الخلفية برمز منتهٍ (كان سيفشل 401 بلا إعادة)
  await ensureFreshToken();
  const res = await fetch(`/api/attachments/${env.attachmentId}`, { headers: { Authorization: "Bearer " + state.token } });
  if (!res.ok) throw new Error("HTTP " + res.status);
  const ctBuf = await res.arrayBuffer();
  // v4-د3: الفك بمفتاح إصدار الرسالة لا بالمفتاح النشط — كانت كل مرفقات ما قبل
  // تدوير مفتاح المجموعة تتحطم (GCM يفشل) بعد كل تدوير. keyForMessage يُشتق الصحيح.
  let decKey = keyCtx;
  if (keyVersion != null && convCtx) {
    try { decKey = await keyForMessage(convCtx, keyVersion); } catch { /* يسقط للمفتاح المثبت */ }
  }
  const ptBuf = await YijCrypto.decryptFile(decKey, ctBuf, env.fileIv);
  if (onBuf) return onBuf(ptBuf);
  const blob = new Blob([ptBuf], { type: env.mime });
  const url = URL.createObjectURL(blob);
  container.innerHTML = "";
  if (env.mime.startsWith("image/")) {
    const img = document.createElement("img");
    img.src = url; img.alt = env.filename;
    img.onclick = () => window.open(url, "_blank");
    container.appendChild(img);
  } else if (env.mime.startsWith("video/")) {
    const v = document.createElement("video"); v.src = url; v.controls = true; container.appendChild(v);
  } else {
    const a = document.createElement("a");
    a.className = "file-card"; a.href = url; a.download = env.filename;
    a.innerHTML = `<span class="f-ico">📄</span><div class="meta"><b></b><small></small></div>`;
    a.querySelector("b").textContent = env.filename;
    a.querySelector("small").textContent = YijUtil.fmtSize(env.size || 0) + " — " + t("pressToDownload");
    container.appendChild(a);
  }
}

// ===== msg menus =====
function placeMenu(menu, anchorEl) {
  document.body.appendChild(menu);
  const rect = anchorEl.getBoundingClientRect();
  menu.style.top = Math.min(rect.bottom + 4, window.innerHeight - 140) + "px";
  menu.style.right = "16px";
  setTimeout(() => document.addEventListener("click", () => menu.remove(), { once: true }), 0);
}
function showReplyMenu(m, env) {
  document.querySelectorAll(".msg-menu").forEach((e) => e.remove());
  const menu = document.createElement("div"); menu.className = "msg-menu";
  addReactBar(menu, m); // N7: تفاعل سريع — للطرفين كلاهما
  const btn = document.createElement("button");
  btn.textContent = "↩ " + t("replyMsg");
  btn.onclick = () => { menu.remove(); setReply(m, env); };
  menu.appendChild(btn);
  placeMenu(menu, document.querySelector(`[data-mid="${m.id}"]`));
}
function showMsgMenu(m, env, msgEl) {
  document.querySelectorAll(".msg-menu").forEach((e) => e.remove());
  const menu = document.createElement("div"); menu.className = "msg-menu";
  addReactBar(menu, m); // N7: تفاعل سريع — للطرفين كلاهما
  const replyBtn = document.createElement("button");
  replyBtn.textContent = "↩ " + t("replyMsg");
  replyBtn.onclick = () => { menu.remove(); setReply(m, env); };
  const copyBtn = document.createElement("button");
  copyBtn.textContent = "⧉ " + t("copyMsg");
  copyBtn.onclick = () => { menu.remove(); navigator.clipboard.writeText(env.x || ""); };
  const editBtn = document.createElement("button");
  editBtn.textContent = "✏ " + t("editMsg");
  editBtn.onclick = () => { menu.remove(); editMessage(m, env, msgEl); };
  const delBtn = document.createElement("button");
  delBtn.textContent = "🗑 " + t("delMsg");
  delBtn.className = "danger";
  delBtn.onclick = () => {
    menu.remove();
    if (confirm(t("delConfirm"))) state.socket.emit("message:delete", { messageId: m.id });
  };
  menu.append(replyBtn, copyBtn, editBtn, delBtn);
  placeMenu(menu, msgEl);
}
function setReply(m, env) {
  state.replyTo = { id: m.id, n: m.senderName, p: (env.x || env.filename || "").slice(0, 80) };
  $("reply-name").textContent = t("replyTo") + ": " + m.senderName;
  $("reply-peek").textContent = state.replyTo.p;
  $("reply-bar").classList.remove("hidden");
  $("msg-input").focus();
}
$("reply-cancel").addEventListener("click", () => {
  state.replyTo = null;
  $("reply-bar").classList.add("hidden");
});
async function editMessage(m, env, msgEl) {
  const current = msgEl.querySelector(".text")?.textContent || "";
  const newText = prompt(t("editPrompt"), current);
  if (!newText || newText === current || !state.activeKey) return;
  const newEnv = { k: "text", x: newText.trim(), r: env.r || null };
  // v4-د9: التعديل يُشفَّر بمفتاح إصدار الرسالة الأصلي — sealEnvelope كان يستخدم
  // المفتاح النشط بينما البث الخادمي يحمل keyVersion الأصلي، فتفشل الفك لدى المستقبلين
  // بعد أي تدوير مفتاح مجموعة (تحديث محلي فقط ينجح)
  const kv = Number.isInteger(m.key_version) ? m.key_version : 1;
  const editKey = kv === (state.activeKeyVersion || 1) ? state.activeKey : await keyForMessage(state.activeConv, kv);
  if (!editKey) return;
  const padded = YijCrypto.padToBucket(JSON.stringify(newEnv), YijCrypto.PADDING_BUCKETS, 0).container;
  const aad = state.activeConv.token
    ? "yijeeb-gw|conv:" + state.activeConv.id + "|kv:" + kv
    : "yijeeb-v2|conv:" + state.activeConv.id + "|snd:" + state.user.id + "|kv:" + kv + "|t:text";
  const { ciphertext, iv } = await YijCrypto.encrypt(editKey, padded, aad);
  state.socket.emit("message:edit", { messageId: m.id, ciphertext, iv });
  // تحديث محلي فوري — صدى message:edited لرسالتي قد لا يُفك (مفتاحها في سجل مرسلي)
  state.envCache.set(m.id, newEnv);
  const span = msgEl.querySelector(".text");
  if (span) span.textContent = newEnv.x;
}

// ===== SEND =====
$("send-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const text = $("msg-input").value.trim();
  if (!text || !state.activeKey || !state.activeConv) return;
  // F4-ت4 (تحضير): هوية المرسل داخل الحمولة المشفرة — لا يراها الخادم في حقول الطريق
  const env = { k: "text", x: text, r: state.replyTo || null, f: state.user.id };
  const sealedEnv = await sealEnvelope(env);
  if (!sealedEnv) return; // تدقيق التقرير الخارجي: فشل حفظ حالة الرتشة — الإرسال ممنوع
  const { ciphertext, iv } = sealedEnv;
  // F4-ت1 + ت2 + ت4 + ت5: طابع مضبب + نوع خارجي ثابت نصي + توجيه برمز معتم + صندوق صادر
  const wire = {
    localId: newLocalId(),
    ciphertext, iv, type: "text",
    ts: YijCrypto.obfuscateTs(Date.now()),
    key_version: state.activeConv.type === "dm" ? 1 : (state.activeKeyVersion || 1),
  };
  if (state.activeConv.token) wire.tk = state.activeConv.token;
  else wire.conversationId = state.activeConv.id; // مسار توافق — محادثات بلا رمز
  await emitWithOutbox(wire);
  $("msg-input").value = "";
  state.replyTo = null;
  $("reply-bar").classList.add("hidden");
});

let typingDebounce = null;
$("msg-input").addEventListener("input", () => {
  if (!state.activeConv) return;
  state.socket.emit("typing", { conversationId: state.activeConv.id, isTyping: true });
  clearTimeout(typingDebounce);
  typingDebounce = setTimeout(() => state.socket.emit("typing", { conversationId: state.activeConv.id, isTyping: false }), 1500);
});

// ===== SEARCH =====
$("search").addEventListener("input", (e) => {
  const q = e.target.value.trim().toLowerCase();
  let any = false;
  document.querySelectorAll("#messages .msg").forEach((el) => {
    const hit = !q || el.textContent.toLowerCase().includes(q);
    el.style.display = hit ? "" : "none";
    if (hit && q) any = true;
  });
  if (q && !any && $("messages").children.length) {
    // لا نتائج — لا نحذف شيئًا، فقط الفلاتر تخفي
  }
});

// ===== ATTACH =====
$("attach-btn").addEventListener("click", () => $("file-input").click());
$("file-input").addEventListener("change", (e) => {
  const file = e.target.files?.[0];
  $("file-input").value = "";
  if (file) sendFile(file, "file");
});

// ===== WEBXDC — ت22: إطلاق تطبيق مصغّر من القائمة المسموحة =====
// مفاتيح العناوين كاملة الحرفية عبر متغير — التوافق مع فاحص i18n على المفاتيح الديناميكية
const APP_TITLES = { poll: "webxdc_poll", list: "webxdc_list" };
$("app-btn").addEventListener("click", () => showAppPicker());
function showAppPicker() {
  if (!state.activeKey || !state.activeConv) return alert(t("keyNotReady"));
  document.querySelectorAll(".msg-menu").forEach((e) => e.remove());
  const menu = document.createElement("div"); menu.className = "msg-menu";
  const title = document.createElement("button");
  title.textContent = "🧩 " + t("webxdcPick");
  title.disabled = true; title.style.opacity = "0.6";
  menu.appendChild(title);
  for (const [id, app] of Object.entries(YijWebXDC.APPS)) {
    const btn = document.createElement("button");
    btn.textContent = app.icon + " " + t(APP_TITLES[id] || id);
    // M4.3: الأذونات المعلنة ظاهرة قبل التفعيل — في عنوان زر الإطلاق
    if (app.permissions) btn.title = t("xdcPerms") + " " + app.permissions.join(" · ");
    btn.onclick = () => { menu.remove(); launchApp(id); };
    menu.appendChild(btn);
  }
  placeMenu(menu, $("app-btn"));
}
async function launchApp(appId, envIn = null) {
  if (!state.activeKey || !state.activeConv) return;
  // v4-د1: تحقق وقت التشغيل من توقيع السجل — كان التحقق وقت البناء حصرًا، وأي طبقة
  // تخدم الأصول يمكنها تبديل مصدر التطبيق ويعمل بلا رفض. الفحص مرة لكل تطبيق بالجلسة.
  if (!(await ensureXdcVerified(appId))) return alert(t("xdcVerifyFail"));
  // v4-د13: تثبيت المحادثة قبل الـawait — كان التوجيه لـstate.activeConv بعد التشفير
  // فيسافر الغلاف لمحادثة غيّرها المستخدم أثناء العملية
  const conv = state.activeConv;
  // إما غلاف جاهز من المضيف (تحديث من إطار تطبيق) أو إطلاق مثيل جذري جديد
  const env = envIn && YijWebXDC.isAppEnv(envIn) && YijWebXDC.INSTANCE_RE.test(String(envIn.i || "")) ? envIn : YijWebXDC.launch(appId);
  if (!env) return;
  env.f = state.user.id;
  const sealedEnv = await sealEnvelope(env);
  if (!sealedEnv) return; // تدقيق التقرير الخارجي: فشل حفظ حالة الرتشة — الإرسال ممنوع
  const { ciphertext, iv } = sealedEnv;
  const wire = {
    localId: newLocalId(),
    ciphertext, iv, type: "text", // النوع الخارجي يبقى نص — الخادم لا يميز رسائل التطبيقات (zero metadata)
    ts: YijCrypto.obfuscateTs(Date.now()),
    key_version: conv.type === "dm" ? 1 : (state.activeKeyVersion || 1),
  };
  if (conv.token) wire.tk = conv.token;
  else wire.conversationId = conv.id;
  await emitWithOutbox(wire);
}

// v4-د1: التحقق من إدخال السجل الموقّع مقابل المصدر الحالي (fail-closed بعد إصلاح xdc-sign)
const xdcVerifiedOnce = new Set();
async function ensureXdcVerified(appId) {
  if (xdcVerifiedOnce.has(appId)) return true;
  if (typeof YijXdcSign === "undefined" || !YijWebXDC.APPS[appId]) return false;
  try {
    const [regRes, srcRes] = await Promise.all([
      fetch("/xdc-registry.json"),
      fetch(YijWebXDC.APPS[appId].src),
    ]);
    if (!regRes.ok || !srcRes.ok) return false;
    const reg = await regRes.json();
    const entry = (reg.entries || []).find((e) => e && e.id === appId);
    if (!entry) return false;
    const v = await YijXdcSign.verifyEntry(reg.pub, entry, await srcRes.text());
    if (!v || !v.ok) return false;
    xdcVerifiedOnce.add(appId);
    return true;
  } catch { return false; }
}

async function sendFile(file, kind, extra = {}) {
  if (!state.activeKey || !state.activeConv) return alert(t("keyNotReady"));
  if (file.size > 30 * 1024 * 1024) return alert(t("sizeLimit"));
  try {
    $("upload-status").classList.remove("hidden");
    $("upload-label").textContent = (kind === "voice" ? t("voice") : file.name) + " …";
    $("upload-progress").style.width = "5%";
    // درس المراجعة 2026-12-16: كائن File لا يمرر crypto.subtle.encrypt —
    // كل الصوتيات كانت تفشل لأن الفرع voice كان يمرر File مباشرة. arrayBuffer دائمًا.
    const buf = await file.arrayBuffer();
    const { ciphertext, iv: fileIv } = await YijCrypto.encryptFile(state.activeKey, buf);
    $("upload-progress").style.width = "20%";

    // YJ-11 (مراجعة 2026-12-17): مسار XHR مباشر لا يمرّ بـapi() — تجديد استباقي
    // قبل الرفع يحمي التبويب العائد من الخلفية برمز منتهٍ (فشل 401 بلا إعادة)
    await ensureFreshToken();
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `/api/attachments?conversationId=${state.activeConv.id}`);
    xhr.setRequestHeader("Authorization", "Bearer " + state.token);
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable) $("upload-progress").style.width = (20 + Math.round((ev.loaded / ev.total) * 70)) + "%";
    };
    const attachmentId = await new Promise((resolve, reject) => {
      xhr.onload = () => {
        try {
          const d = JSON.parse(xhr.responseText);
          if (xhr.status >= 200 && xhr.status < 300) resolve(d.id);
          else reject(new Error(d.error || "upload failed"));
        } catch { reject(new Error("bad response")); }
      };
      xhr.onerror = () => reject(new Error("network error"));
      xhr.send(ciphertext);
    });

    const env = {
      k: kind, filename: file.name || (kind === "voice" ? "voice.webm" : "file"),
      mime: file.type || "application/octet-stream", size: file.size,
      attachmentId, fileIv, f: state.user.id, ...extra,
    };
    const sealedEnv = await sealEnvelope({ ...env, k: kind }, kind);
    if (!sealedEnv) return; // تدقيق التقرير الخارجي: فشل حفظ حالة الرتشة — الإرسال ممنوع
    const { ciphertext: msgCt, iv: msgIv } = sealedEnv;
    // F4-ت2 + ت4: النوع الخارجي ثابت نصي والتوجيه برمز معتم — النوع الحقيقي داخل الحمولة المشفرة
    const wire = {
      localId: newLocalId(),
      ciphertext: msgCt, iv: msgIv, type: "text",
      ts: YijCrypto.obfuscateTs(Date.now()),
      attachmentId, key_version: state.activeConv.type === "dm" ? 1 : (state.activeKeyVersion || 1),
    };
    if (state.activeConv.token) wire.tk = state.activeConv.token;
    else wire.conversationId = state.activeConv.id;
    await emitWithOutbox(wire);
    $("upload-progress").style.width = "100%";
    setTimeout(() => $("upload-status").classList.add("hidden"), 400);
  } catch (err) {
    alert("✗ " + err.message);
    $("upload-status").classList.add("hidden");
  }
}

// ===== VOICE NOTES =====
let mediaRec = null, recChunks = [], recTimer = null, recStart = 0;
$("mic-btn").addEventListener("click", async () => {
  if (mediaRec) return;
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const mime = ["audio/webm;codecs=opus", "audio/webm", "audio/mp4", "audio/ogg"].find((m) => MediaRecorder.isTypeSupported(m)) || "";
    mediaRec = new MediaRecorder(stream, mime ? { mimeType: mime } : undefined);
    recChunks = [];
    mediaRec.ondataavailable = (e) => recChunks.push(e.data);
    mediaRec.start();
    recStart = Date.now();
    $("rec-bar").classList.remove("hidden");
    $("send-form").style.display = "none";
    recTimer = setInterval(() => ($("rec-time").textContent = YijUtil.fmtDur((Date.now() - recStart) / 1000)), 300);
  } catch { alert(t("micDenied")); }
});
$("rec-cancel").addEventListener("click", () => stopRecording(false));
$("rec-send").addEventListener("click", () => stopRecording(true));
function stopRecording(send) {
  if (!mediaRec) return;
  const dur = (Date.now() - recStart) / 1000;
  clearInterval(recTimer);
  const rec = mediaRec;
  mediaRec = null;
  rec.onstop = async () => {
    rec.stream.getTracks().forEach((tr) => tr.stop());
    $("rec-bar").classList.add("hidden");
    $("send-form").style.display = "";
    if (!send) return;
    const blob = new Blob(recChunks, { type: rec.mimeType || "audio/webm" });
    if (blob.size < 800) return;
    const file = new File([blob], "voice.webm", { type: rec.mimeType || "audio/webm" });
    await sendFile(file, "voice", { dur: Math.max(1, Math.round(dur)) });
  };
  rec.stop();
}

// ===== NEW CHAT =====
// G-2: زر مجموعة جديدة في نافذة المجموعات — يفتح نافذة الإنشاء نفسها
$("new-group-btn").addEventListener("click", () => $("group-modal").classList.remove("hidden"));

$("new-chat").addEventListener("click", () => {
  const choice = prompt(t("newChatQ"));
  if (choice === "1") {
    const username = prompt(t("usernameQ"));
    if (username) createDM(username.trim());
  } else if (choice === "2") {
    $("group-modal").classList.remove("hidden");
  }
});

async function createDM(handle) {
  try {
    // التقنية 2: يمكن فتح محادثة بالعنوان المشتق YJ-… أو باسم المستخدم
    const addr = (typeof YijIdentity !== "undefined") ? YijIdentity.normalizeAddress(handle) : null;
    if (!addr && handle.toLowerCase() === state.user.username.toLowerCase()) return;
    const existing = state.convs.find((c) => c.type === "dm" && (
      (addr && c.peerAddress === addr) ||
      (!addr && c.peerUsername && c.peerUsername.toLowerCase() === handle.toLowerCase())
    ));
    if (existing) return openConversation(existing);
    const { id } = await api("/api/conversations", { method: "POST", body: JSON.stringify({ type: "dm", members: [addr || handle] }) });
    await loadConversations();
    const conv = state.convs.find((c) => c.id === id);
    if (conv) openConversation(conv);
  } catch (err) { alert(trError(err.message)); }
}

$("close-group-modal").addEventListener("click", () => $("group-modal").classList.add("hidden"));
$("group-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const name = $("group-name").value.trim();
  const usernames = $("group-members").value.split(",").map((s) => s.trim()).filter(Boolean);
  const type = $("group-type").value;
  $("group-modal").classList.add("hidden");
  try {
    // F5-ت19: المجموعات الجديدة غرف دائمة برابط مشاركة — القناة تبقى كما هي
    const created = type === "group"
      ? await api("/api/rooms", { method: "POST", body: JSON.stringify({ name, members: [] }) })
      : await api("/api/conversations", { method: "POST", body: JSON.stringify({ type, name, members: [] }) });
    const id = created.id;
    const added = [];
    for (const u of usernames) {
      try { const r = await api(`/api/conversations/${id}/members`, { method: "POST", body: JSON.stringify({ username: u }) }); added.push(r.member); } catch {}
    }
    const groupKey = await YijCrypto.generateGroupKey();
    const entries = [];
    // W3 (CR-010): أغلفة الإنشاء مربوطة بسياقها — الإصدار 2 كما يعلن bulk أدناه
    const selfAad = YijCrypto.groupKeyAAD(id, 2, state.myKeys.publicKey, state.myKeys.publicKey);
    const selfEntry = await YijCrypto.wrapGroupKeyForMember(groupKey, state.myKeys.privateKey, state.myKeys.publicKey, selfAad);
    entries.push({ userId: state.user.id, ...selfEntry });
    for (const m of added) {
      // KWAEN-4 (CR-002): اللف لمفاتيح موثقة العنوان حصرًا — استبدال خادمي يُكشف ويُتخطى
      if (!(await peerKeyVerified(m.public_key, m.address))) { console.warn("[keys] skip wrap: address mismatch for member", m.id); continue; }
      const aad = YijCrypto.groupKeyAAD(id, 2, state.myKeys.publicKey, m.public_key);
      const w = await YijCrypto.wrapGroupKeyForMember(groupKey, state.myKeys.privateKey, m.public_key, aad);
      entries.push({ userId: m.id, ...w });
    }
    await api(`/api/conversations/${id}/group-key/bulk`, { method: "POST", body: JSON.stringify({ entries, key_version: 2 }) });
    await loadConversations();
    const conv = state.convs.find((c) => c.id === id);
    if (conv) { state.activeKey = groupKey; state.activeKeyVersion = 2; openConversation(conv); }
  } catch (err) { alert("✗ " + err.message); }
});

// ===== ROTATE KEY =====
$("rotate-key").addEventListener("click", async () => {
  if (!state.activeConv || state.activeConv.type === "dm") return;
  if (!confirm("🔄?")) return;
  try { await rotateGroupKey(state.activeConv); }
  catch (e) { alert("✗ " + e.message); }
});

// ===== المرحلة 3 (تقييم): إدارة المجموعة — أدوار/إزالة/مغادرة + علاج المفاتيح =====
// الجولة البحثية (درس MLS RFC 9420 / Sender-Keys): التدوير إجراء واحد لا اجتهاد فيه —
// كل تغيّر عضوية يرفع الإصدار: المشرف المتصل يدوّر حيًا، ومن فاته العلم الخادمي يجعله
// أول من يفتح المحادثة يلف إصدارًا جديدًا حتى لو كان الجميع متقطعين لحظة التغيّر.
async function rotateGroupKey(conv) {
  if (!conv || conv.type === "dm") return null;
  const { members } = await api(`/api/conversations/${conv.id}/members`);
  const me = members.find((m) => m.id === state.user.id);
  if (!me || !["owner", "admin"].includes(me.role)) return null;
  const st = await api(`/api/conversations/${conv.id}/key-state`);
  const newKey = await YijCrypto.generateGroupKey();
  const entries = [];
  for (const m of members) {
    // KWAEN-4 (CR-002): التدوير لا يلف لمفاتيح غير موثقة العنوان
    if (m.id === state.user.id || !(await peerKeyVerified(m.public_key, m.address))) continue;
    const aad = YijCrypto.groupKeyAAD(conv.id, st.current + 1, state.myKeys.publicKey, m.public_key);
    const w = await YijCrypto.wrapGroupKeyForMember(newKey, state.myKeys.privateKey, m.public_key, aad);
    entries.push({ userId: m.id, ...w });
  }
  const v = st.current + 1;
  await api(`/api/conversations/${conv.id}/group-key/bulk`, { method: "POST", body: JSON.stringify({ entries, key_version: v }) });
  state.activeKey = newKey;
  state.activeKeyVersion = v;
  return v;
}

async function healGroupKeys(conv) {
  if (!state.activeKey || !conv || conv.type === "dm") return;
  try {
    const { members } = await api(`/api/conversations/${conv.id}/members`);
    const me = members.find((m) => m.id === state.user.id);
    if (!me || !["owner", "admin"].includes(me.role)) return;
    const st = await api(`/api/conversations/${conv.id}/key-state`);
    if (st.mine !== st.current) return;
    for (const m of members) {
      if (m.id === state.user.id || !(await peerKeyVerified(m.public_key, m.address))) continue;
      try {
        const aad = YijCrypto.groupKeyAAD(conv.id, st.current, state.myKeys.publicKey, m.public_key);
        const w = await YijCrypto.wrapGroupKeyForMember(state.activeKey, state.myKeys.privateKey, m.public_key, aad);
        await api(`/api/conversations/${conv.id}/group-key/for-member`, { method: "POST", body: JSON.stringify({ userId: m.id, ...w }) });
      } catch { /* 409 = عنده الإصدار الحالي — سليم */ }
    }
  } catch { /* العلاج أفضل جهد */ }
}
async function renderManageModal() {
  const list = $("manage-members");
  list.innerHTML = "";
  let members = [];
  try { ({ members } = await api(`/api/conversations/${state.activeConv.id}/members`)); } catch { return; }
  const me = members.find((m) => m.id === state.user.id);
  const iOwner = !!me && me.role === "owner";
  for (const m of members) {
    const row = document.createElement("div");
    row.style.cssText = "display:flex;align-items:center;gap:8px;padding:6px 0;";
    const name = document.createElement("b");
    name.textContent = m.username + (m.id === state.user.id ? " (" + t("you") + ")" : "");
    name.style.flex = "1";
    const role = document.createElement("small");
    role.textContent = m.role === "owner" ? t("roleOwner") : m.role === "admin" ? t("roleAdmin") : t("roleMember");
    row.append(name, role);
    if (m.id !== state.user.id && m.role !== "owner") {
      if (iOwner) {
        const rb = document.createElement("button");
        rb.className = "ghost";
        rb.textContent = m.role === "admin" ? t("demoteMember") : t("promoteAdmin");
        rb.onclick = async () => {
          try {
            await api(`/api/conversations/${state.activeConv.id}/members/${m.id}/role`, { method: "PATCH", body: JSON.stringify({ role: m.role === "admin" ? "member" : "admin" }) });
            renderManageModal();
          } catch (e) { alert("✗ " + e.message); }
        };
        row.appendChild(rb);
      }
      if (iOwner || m.role === "member") {
        const xb = document.createElement("button");
        xb.className = "ghost";
        xb.textContent = "✕";
        xb.title = t("removeMember");
        xb.onclick = async () => {
          if (!confirm(t("confirmRemoveMember"))) return;
          try {
            await api(`/api/conversations/${state.activeConv.id}/members/${m.id}`, { method: "DELETE" });
            renderManageModal();
          } catch (e) { alert("✗ " + e.message); }
        };
        row.appendChild(xb);
      }
    }
    list.appendChild(row);
  }
}
$("manage-group").addEventListener("click", async () => {
  if (!state.activeConv || state.activeConv.type === "dm") return;
  await renderManageModal();
  $("manage-modal").classList.remove("hidden");
});
$("close-manage").addEventListener("click", () => $("manage-modal").classList.add("hidden"));
$("leave-group").addEventListener("click", async () => {
  if (!state.activeConv || !confirm(t("confirmLeave"))) return;
  try {
    await api(`/api/conversations/${state.activeConv.id}/leave`, { method: "POST" });
    $("manage-modal").classList.add("hidden");
    $("back").click();
  } catch (e) { alert("✗ " + e.message); }
});

// ===== STORIES (G-2: نافذة الحالات — كانت نافذة منبثقة) =====
// H-04 الجذري: القصة مشفرة بمفتاح عشوائي ويُغلَّف لكل مستلم (المؤلف + دائرة المشتركين)
async function openStories() {
  try {
    const { stories } = await api("/api/stories");
    const list = $("stories-list");
    list.innerHTML = "";
    for (const s of stories) {
      const el = document.createElement("div"); el.className = "story-item";
      const b = document.createElement("b"); b.textContent = s.username;
      const p = document.createElement("p");
      try {
        if (!s.wrappedKey || !s.authorPublicKey || !state.myKeys) throw new Error("no key");
        // W3 (CR-010): أغلفة القصص الجديدة مربوطة بسياق «story|المالك|المستقبل» —
        // غلاف مجموعة لا يصلح قصةً ولا العكس؛ الأغلفة القديمة بلا بادئة تبقى مقروءة
        const storyAad = YijCrypto.groupKeyAAD("story", "", s.authorPublicKey, state.myKeys.publicKey);
        const key = await YijCrypto.unwrapGroupKey(
          { wrapped_key: s.wrappedKey, iv: s.keyIv },
          state.myKeys.privateKey,
          s.authorPublicKey,
          storyAad,
        );
        p.textContent = await YijCrypto.decrypt(key, s.ciphertext, s.iv);
      } catch { p.textContent = "🔒"; }
      const sm = document.createElement("small");
      sm.textContent = new Date(s.createdAt).toLocaleString(state.locale);
      el.append(b, p, sm);
      list.appendChild(el);
    }
  } catch {}
}
$("story-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const text = $("story-input").value.trim();
  if (!text) return;
  try {
    // مفتاح عشوائي للقصة، ويُغلَّف لكل مستلم (المؤلف + أطراف المحادثات الخاصة — بحد 50)
    const key = await YijCrypto.generateGroupKey();
    const { ciphertext, iv } = await YijCrypto.encrypt(key, text);
    const seen = new Set([state.user.id]);
    const wrapped = [];
    const storySelfAad = YijCrypto.groupKeyAAD("story", "", state.myKeys.publicKey, state.myKeys.publicKey);
    const selfW = await YijCrypto.wrapGroupKeyForMember(key, state.myKeys.privateKey, state.myKeys.publicKey, storySelfAad);
    wrapped.push({ userId: state.user.id, ...selfW });
    for (const c of state.convs) {
      if (c.type !== "dm" || !c.peerId || !c.peerPublicKey || seen.has(c.peerId)) continue;
      seen.add(c.peerId);
      if (wrapped.length >= 50) break;
      // KWAEN-4 (CR-002): مفاتيح القصص تُلف لمفاتيح موثقة العنوان حصرًا
      if (!(await peerKeyVerified(c.peerPublicKey, c.peerAddress))) continue;
      const storyAad = YijCrypto.groupKeyAAD("story", "", state.myKeys.publicKey, c.peerPublicKey);
      const w = await YijCrypto.wrapGroupKeyForMember(key, state.myKeys.privateKey, c.peerPublicKey, storyAad);
      wrapped.push({ userId: c.peerId, ...w });
    }
    await api("/api/stories", { method: "POST", body: JSON.stringify({ ciphertext, iv, type: "text", wrapped }) });
    $("story-input").value = "";
    openStories();
  } catch (err) { alert("✗ " + err.message); }
});

// ===== SETTINGS =====
$("settings-btn").addEventListener("click", () => {
  $("theme-select").value = document.documentElement.dataset.theme || "dark";
  updateLockUi();
  updateAppLockUi();
  updateAddressUi();
  initRulesUI().catch(() => {});
  updateGoogleCloudUi().catch(() => {}); // G-1: حالة الربط بجوجل والحفظ السحابي
  $("settings-modal").classList.remove("hidden");
  loadSecurityPanel();
});

// التقنية 2: عرض العنوان المشتق من المفتاح العام في الإعدادات مع نسخ
async function updateAddressUi() {
  const el = $("addr-value");
  if (!el) return;
  if (!state.myKeys || !state.myKeys.publicKey || typeof YijIdentity === "undefined") { el.textContent = "—"; return; }
  try { el.textContent = await YijIdentity.deriveAddress(state.myKeys.publicKey); }
  catch { el.textContent = "—"; }
}
const copyAddrBtn = $("copy-addr");
if (copyAddrBtn) copyAddrBtn.addEventListener("click", () => {
  const a = $("addr-value").textContent;
  if (!a || a === "—") return;
  navigator.clipboard.writeText(a);
  copyAddrBtn.textContent = t("addrCopied");
  setTimeout(() => (copyAddrBtn.textContent = t("addrCopy")), 1500);
});

// ===== F4-ت6 + ت26: القواعد المحلية المشفرة + وضع المشغول =====
// مفتاح عشوائي للجهاز في IndexedDB (لا يغادر المتصفح) يشفّر القواعد — لا يعبر
// أي حقل منها إلى الخادم حفاظًا على الميتاداتا.
let rulesState = { mentions: [], ignores: [], busy: false, busyText: "", busyHours: "", busyExceptions: [], jitter: false };
let rulesLoaded = false;
async function rulesKeyPass() {
  // v4-د5م: العبارة العشوائية تُحفظ في الخزنة (مغلّفة بمفتاح الجهاز) عند توفرها —
  // كانت تُكتب نصًا صريحًا في IndexedDB بجوار blob المشفر نفسه (إخفاء شكل لا تشفيرًا).
  // نسخ idb القديمة تبقى مقروءة للتوافق، والجديدة لا تُكتب فيها.
  let pass = null;
  const vaultOn = typeof YijVault !== "undefined" && YijVault.isUnlocked();
  if (vaultOn) { try { pass = await YijVault.get("rulesKeyPass"); } catch { /* */ } }
  if (!pass) { try { pass = await idbGet("rulesKeyPass"); } catch { /* */ } }
  if (!pass) {
    pass = YijCrypto.b64(crypto.getRandomValues(new Uint8Array(32)));
    if (vaultOn) { try { await YijVault.put("rulesKeyPass", pass); return pass; } catch { /* يسقط لـidb */ } }
    await idbPut("rulesKeyPass", pass);
  }
  return pass;
}
async function loadLocalRules() {
  if (rulesLoaded) return rulesState;
  try {
    const blob = await idbGet("rulesBlob");
    if (blob && blob.encrypted) {
      const pass = await rulesKeyPass();
      const key = await YijCrypto.derivePasswordKey(pass, blob.salt, blob.iterations || 600000);
      rulesState = { ...rulesState, ...(await YijCrypto.decryptJson(key, blob)) };
    } else {
      // توافق: إعدادات بلا تشفير من نسخة سابقة — تُشفَّر عند أول حفظ
      try {
        const raw = localStorage.getItem("yijeeb_rules");
        if (raw) rulesState = { ...rulesState, ...JSON.parse(raw) };
      } catch { /* */ }
    }
  } catch { /* قواعد مفقودة = افتراضيات */ }
  rulesLoaded = true;
  return rulesState;
}
async function saveLocalRules(next) {
  rulesState = { ...rulesState, ...next };
  const pass = await rulesKeyPass();
  const saltB64 = YijCrypto.b64(crypto.getRandomValues(new Uint8Array(16)));
  const key = await YijCrypto.derivePasswordKey(pass, saltB64, 600000);
  const payload = await YijCrypto.encryptJson(key, rulesState);
  await idbPut("rulesBlob", { encrypted: true, salt: saltB64, iterations: 600000, ...payload });
}
async function initRulesUI() {
  const rs = await loadLocalRules();
  const mEl = $("mentions-rules"), iEl = $("ignores-rules"), bEl = $("busy-toggle"),
        tEl = $("busy-text"), hEl = $("busy-hours"), xEl = $("busy-exceptions"), jEl = $("jitter-toggle");
  if (mEl) mEl.value = rs.mentions.join(", ");
  if (iEl) iEl.value = rs.ignores.join(", ");
  if (bEl) bEl.checked = !!rs.busy;
  if (tEl) tEl.value = rs.busyText || "";
  if (hEl) hEl.value = rs.busyHours || "";
  if (xEl) xEl.value = (rs.busyExceptions || []).join(", ");
  if (jEl) jEl.checked = localStorage.getItem("yijeeb_jitter") === "1";
}
const saveRulesDebounced = (() => {
  let t = null;
  return () => {
    clearTimeout(t);
    t = setTimeout(async () => {
      try {
        await saveLocalRules({
          mentions: (typeof YijLocalRules !== "undefined" ? YijLocalRules.parseKeywords($("mentions-rules").value) : []),
          ignores: (typeof YijLocalRules !== "undefined" ? YijLocalRules.parseKeywords($("ignores-rules").value) : []),
        });
        $("rules-status").textContent = t("rulesSaved");
      } catch { $("rules-status").textContent = "✗"; }
    }, 600);
  };
})();
["mentions-rules", "ignores-rules"].forEach((id) => {
  const el = $(id);
  if (el) el.addEventListener("input", saveRulesDebounced);
});
const jitterToggle = $("jitter-toggle");
if (jitterToggle) jitterToggle.addEventListener("change", () => {
  localStorage.setItem("yijeeb_jitter", jitterToggle.checked ? "1" : "0");
});
const busyToggle = $("busy-toggle");
if (busyToggle) busyToggle.addEventListener("change", saveBusySettings);
["busy-text", "busy-hours", "busy-exceptions"].forEach((id) => {
  const el = $(id);
  if (el) el.addEventListener("input", saveBusySettings);
});
async function saveBusySettings() {
  try {
    const hours = $("busy-hours").value.trim();
    if (hours && typeof YijLocalRules !== "undefined" && !YijLocalRules.parseWindow(hours)) {
      $("busy-status").textContent = t("busyHoursBad");
      return;
    }
    await saveLocalRules({
      busy: $("busy-toggle").checked,
      busyText: $("busy-text").value.trim().slice(0, 300),
      busyHours: hours,
      busyExceptions: (typeof YijLocalRules !== "undefined" ? YijLocalRules.parseKeywords($("busy-exceptions").value) : []),
    });
    $("busy-status").textContent = t("busySaved");
  } catch { $("busy-status").textContent = "✗"; }
}

// ===== F4-ت15: النسخة الاحتياطية المشفرة (تصدير/استيراد) =====
const backupExportBtn = $("backup-export-btn");
if (backupExportBtn) backupExportBtn.addEventListener("click", async () => {
  const pass = prompt(t("backupPass"));
  if (!pass) return;
  $("backup-status").textContent = "…";
  try {
    const raw = await api("/api/backup/export");
    // تشفير محلي بعبارة المستخدم مربوط بالحساب: PBKDF2-SHA256 600k + AES-GCM + AAD (M2.4 v2)
    const encrypted = await YijCrypto.createKeyBackup(pass, raw, { aad: state.user.username });
    const blob = new Blob([JSON.stringify({ format: "yijeeb-backup", ...encrypted })], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "yijeeb-backup-" + new Date().toISOString().slice(0, 10) + ".json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 3000);
    $("backup-status").textContent = t("backupDone");
  } catch (e) { $("backup-status").textContent = "✗ " + (e && e.message || ""); }
});
const backupImportBtn = $("backup-import-btn");
const backupFileInput = $("backup-file");
if (backupImportBtn && backupFileInput) {
  backupImportBtn.addEventListener("click", () => backupFileInput.click());
  backupFileInput.addEventListener("change", async () => {
    const file = backupFileInput.files && backupFileInput.files[0];
    backupFileInput.value = "";
    if (!file) return;
    const pass = prompt(t("backupImportPass"));
    if (!pass) return;
    $("backup-status").textContent = "…";
    try {
      const blob = JSON.parse(await file.text());
      const payload = await YijCrypto.restoreFromBackup(pass, blob);
      if (!payload || !Array.isArray(payload.conversations)) throw new Error("bad payload");
      // تدقيق التقرير الخارجي (P1): تمرير مرفقات النسخة لاستعادة كاملة (ملفات مشفرة كما هي)
      const r = await api("/api/backup/import", { method: "POST", body: JSON.stringify({ conversations: payload.conversations }) });
      if (!r || r.error) throw new Error(r && r.error || "import failed");
      await loadConversations();
      $("backup-status").textContent = t("backupImported") + ` (${r.created})`;
    } catch (e) {
      $("backup-status").textContent = t("backupBad") + (/passphrase| OperationError|bad/i.test(e && e.message || "") ? "" : " — " + (e && e.message || ""));
    }
  });
}

// ===== G-1: الدخول عبر جوجل + الحفظ السحابي المشفر للمراسلات =====
async function handleGoogleCredential(credential) {
  $("auth-error").textContent = "";
  const gWrap = $("google-btn-wrap");
  if (gWrap) gWrap.style.opacity = "0.5";
  try {
    state.locale = $("locale").value;
    localStorage.setItem("yijeeb_locale", state.locale);
    applyI18n(state.locale);
    const body = { credential, device: await devicePayload(), locale: state.locale };
    let data = await api("/api/auth/google", { method: "POST", body: JSON.stringify(body) });
    if (data && data.totp_required) {
      const code = prompt(t("twoFaPrompt"));
      if (!code) throw new Error(t("twoFaRequired"));
      data = await api("/api/auth/google", { method: "POST", body: JSON.stringify({ ...body, code: String(code).trim() }) });
    }
    let kp = null;
    if (data && data.needs_keys) {
      // حساب جديد عبر جوجل — توليد هوية E2EE جديدة (نفس مسار التسجيل تمامًا)
      kp = await YijCrypto.genKeypair();
      data = await api("/api/auth/google", { method: "POST", body: JSON.stringify({ ...body, publicKey: kp.publicKey }) });
    }
    state.token = data.token;
    state.user = data.user;
    state.refresh = data.refresh || null; // YJ-11: زوج التحديث يُخزن مع الجلسة
    saveSessionToken(data.token);
    saveRefreshToken(data.refresh || null);
    if (kp && data.user && data.user.public_key === kp.publicKey) {
      // حساب أُنشئ الآن بمفاتيح هذا الجهاز — حفظ الهوية + رمز الاستعادة كما في التسجيل
      state.myKeys = kp;
      await storeKeypair(kp);
      const code = YijCrypto.generateRecoveryCode();
      // نسخة مفاتيح الحساب الخادمية تبقى v1 — نفس سبب تدفق التسجيل
      const backup = await YijCrypto.createKeyBackup(code, kp);
      await api("/api/auth/key-backup", { method: "POST", body: JSON.stringify(backup) });
      showRecoveryCode(code);
    } else {
      kp = null;
      const local = await loadKeypair();
      const serverPk = data.user && data.user.public_key;
      if (!local || !serverPk || local.publicKey !== serverPk) {
        // WS-3.2b: جهاز بلا هوية محلية — النقل المشفر أولًا ثم رمز الاستعادة
        const transferred = await tryDeviceKeyTransfer(serverPk);
        if (!transferred) {
          const restored = await promptRestore(serverPk);
          if (!restored || !state.myKeys || !serverPk || state.myKeys.publicKey !== serverPk) {
            clearSessionToken();
            state.token = null;
            throw new Error(t("restoreFail"));
          }
        }
      } else {
        state.myKeys = local;
      }
    }
    await enterApp();
  } catch (err) {
    $("auth-error").textContent = trError(err.message);
  } finally {
    if (gWrap) gWrap.style.opacity = "";
  }
}
if (typeof YijGoogle !== "undefined" && $("google-btn-wrap")) {
  YijGoogle.init({ onCredential: handleGoogleCredential }).catch(() => {});
}

// G-1: الحفظ السحابي المشفر — نفس مغلّف ملف النسخة الاحتياطية تمامًا (PBKDF2 + AES-GCM)
async function updateGoogleCloudUi() {
  const st = $("google-status");
  if (!st) return;
  const linked = !!(state.user && state.user.google_linked);
  st.textContent = linked
    ? t("gCloudLinked") + (state.user.google_email ? " (" + state.user.google_email + ")" : "")
    : t("gCloudNotLinked");
  const saveBtn = $("gcloud-save-btn"), restoreBtn = $("gcloud-restore-btn");
  if (saveBtn) saveBtn.disabled = !linked;
  if (restoreBtn) restoreBtn.disabled = !linked;
}
const gcloudSaveBtn = $("gcloud-save-btn");
if (gcloudSaveBtn) gcloudSaveBtn.addEventListener("click", async () => {
  const pass = prompt(t("backupPass"));
  if (!pass) return;
  $("gcloud-status").textContent = "…";
  try {
    const raw = await api("/api/backup/export");
    const encrypted = await YijCrypto.createKeyBackup(pass, raw, { aad: state.user.username });
    await api("/api/backup/cloud", { method: "POST", body: JSON.stringify({ format: "yijeeb-backup", ...encrypted }) });
    $("gcloud-status").textContent = t("gCloudSaved");
  } catch (e) { $("gcloud-status").textContent = "✗ " + (e && e.message || ""); }
});
const gcloudRestoreBtn = $("gcloud-restore-btn");
if (gcloudRestoreBtn) gcloudRestoreBtn.addEventListener("click", async () => {
  $("gcloud-status").textContent = "…";
  try {
    const r = await api("/api/backup/cloud");
    const pass = prompt(t("backupImportPass"));
    if (!pass) { $("gcloud-status").textContent = ""; return; }
    // السحابي مقيد بالحساب — نصرّح بالسياق لرفض أي نسخة منقولة لحساب آخر (M2.4 v2)
    const payload = await YijCrypto.restoreFromBackup(pass, r.blob, { aad: state.user.username });
    if (!payload || !Array.isArray(payload.conversations)) throw new Error("bad payload");
    // تدقيق التقرير الخارجي (P1): تمرير مرفقات النسخة السحابية لاستعادة كاملة
    const imp = await api("/api/backup/import", { method: "POST", body: JSON.stringify({ conversations: payload.conversations }) });
    await loadConversations();
    showTab("chats");
    $("gcloud-status").textContent = t("backupImported") + ` (${imp.created})`;
  } catch (e) {
    $("gcloud-status").textContent = /no cloud backup/.test(e && e.message || "") ? t("gCloudNone") : "✗ " + (e && e.message || "");
  }
});

// التقنية 1: أزرار قفل الهوية المحلية
const lockEnableBtn = $("lock-enable-btn");
if (lockEnableBtn) lockEnableBtn.addEventListener("click", async () => {
  const p1 = prompt(t("lockNewPass"));
  if (!p1) return;
  const p2 = prompt(t("lockConfirmPass"));
  if (p1 !== p2) { flashStatus(t("lockMismatch")); return; }
  identityLockPass = p1;
  identityStore.setLockPass(p1);
  if (state.myKeys) await storeKeypair(state.myKeys);
  updateLockUi();
});
const lockDisableBtn = $("lock-disable-btn");
if (lockDisableBtn) lockDisableBtn.addEventListener("click", async () => {
  const pass = prompt(t("lockAskPass"));
  if (!pass) return;
  const blob = await idbGet("myKeypair");
  if (blob && blob.encrypted) {
    try {
      const key = await YijCrypto.derivePasswordKey(pass, blob.salt, blob.iterations);
      state.myKeys = await YijCrypto.decryptJson(key, blob);
    } catch { alert(t("lockBadPass")); return; }
  }
  identityLockPass = null;
  identityStore.setLockPass(null);
  // W3 (CR-009): بعد تعطيل العبارة تعود الهوية للخزنة (مفتاح الجهاز) لا لنص صريح
  if (state.myKeys) await storeKeypair(state.myKeys);
  updateLockUi();
});
// ===== F5-ت13: الخزنة المشفرة — حالة الرتشة المحلية (yijeeb-dr:*) مشفرة على السكون =====
const DR_LS_PREFIX = "yijeeb-dr";
function vaultActive() { return typeof YijVault !== "undefined" && localStorage.getItem("yijeeb_vault_on") === "1"; }
// مراجعة 2026-12 (v4-ع7): مهايئ الخزنة للرتشة يُربط عند كل فتح/تفعيل لا عند الإقلاع حصرًا —
// كان الإرباط مرة واحدة في boot؛ تفعيل/ترقية الخزنة وسط الجلسة كان يترك المهايئ غير مربوط
// فتقرأ loadState من localStorage (فارغ) وتُعاد تهيئة الخيوط، ويعيد saveState كتابة
// RK/CK/DHs.priv نصًا صريحًا — عكس غرض التفعيل. المهايئ المربوط دائمًا يحسم عند كل نداء:
// خزنة مقفلة = فشل مرئي (TYB-9) بدل كتابة نصية، ولا سقوط إلى localStorage بعد الترحيل.
async function wireRatchetVaultAdapter() {
  if (typeof YijVault === "undefined" || typeof YijRatchet === "undefined") return;
  if (!vaultActive()) return;
  try { if (!(await YijVault.isConfigured())) return; } catch { return; }
  YijRatchet.setStorageAdapter({
    async get(k) { if (!YijVault.isUnlocked()) return null; try { return await YijVault.get(k); } catch { return null; } },
    async set(k, v) { if (!YijVault.isUnlocked()) throw new Error("vault locked"); await YijVault.put(k, v); },
    async del(k) { try { await YijVault.remove(k); } catch { /* */ } },
    async keys(p) { if (!YijVault.isUnlocked()) return []; try { return (await YijVault.listItems()).filter((n) => n.startsWith(p)); } catch { return []; } },
  });
}
function vaultKeysList() {
  return Object.keys(localStorage).filter((k) => k.startsWith(DR_LS_PREFIX));
}
// ترحيل بنود الرتشة من التخزين الصريح إلى الخزنة (يُستدعى عند التفعيل وقبل القفل)
async function vaultMigrateIn() {
  const keys = vaultKeysList();
  let n = 0;
  for (const k of keys) {
    const raw = localStorage.getItem(k);
    if (raw == null) continue;
    let val;
    try { val = JSON.parse(raw); } catch { continue; }
    await YijVault.put(k, val);
    localStorage.removeItem(k);
    n++;
  }
  return n;
}
// (ADR-007) استُبدلت بإعادة الإصدار النصي: الخزنة وعاء الحالة مباشرة عبر مهايئ الرتشة
// — الدالة القديمة vaultRestoreOut حُذفت فلا نسخة نصية تُعاد عند الإقلاع
async function vaultUpdateUi() {
  const enabled = await YijVault.isConfigured();
  const unlocked = YijVault.isUnlocked();
  const m = await YijVault.mode();
  const show = vaultActive() && enabled;
  // درس المراجعة 2026-12-16: زر التفعيل = ترقية الخزنة الافتراضية (مفتاح جهاز)
  // إلى عبارة صريحة — يظهر في نمط الجهاز حصرًا؛ نمط العبارة يُفتح عند الإقلاع
  $("vault-enable-btn").classList.toggle("hidden", !show || m !== "device");
  $("vault-lock-btn").classList.toggle("hidden", !show || !unlocked);
  $("vault-status").textContent = !enabled ? "" : (unlocked ? t("vaultUnlocked") : t("vaultLocked"));
}
const vaultEnableBtn = $("vault-enable-btn");
if (vaultEnableBtn) vaultEnableBtn.addEventListener("click", async () => {
  const p1 = prompt(t("vaultNewPass"));
  if (!p1) return;
  const p2 = prompt(t("vaultConfirmPass"));
  if (p1 !== p2) { $("vault-status").textContent = t("vaultMismatch"); return; }
  try {
    if (await YijVault.isConfigured()) {
      // درس المراجعة 2026-12-16: خزنة افتراضية (مفتاح جهاز) موجودة — الزر يرقّيها
      // لعبارة صريحة: إعادة تغليف المفتاح الرئيسي بلا مساس البنود
      const ok = await YijVault.upgradeToPassphrase(p1);
      if (!ok) throw new Error("upgrade failed");
      localStorage.setItem("yijeeb_vault_mode", "passphrase");
      await wireRatchetVaultAdapter(); // v4-ع7: الإرباط عند الترقية لا عند الإقلاع حصرًا
      await vaultUpdateUi();
      $("vault-status").textContent = t("vaultEnabledMsg");
      return;
    }
    // تحصين H1: enable يعيد false لخزنة مفعّلة (حتى المقفلة) — لا تفعيل ثانٍ أبدًا
    const ok = await YijVault.enable(p1);
    if (ok === false) throw new Error("already enabled");
    const migrated = await vaultMigrateIn();
    localStorage.setItem("yijeeb_vault_on", "1");
    localStorage.setItem("yijeeb_vault_mode", "passphrase");
    await wireRatchetVaultAdapter(); // v4-ع7: الإرباط عند التفعيل الأولي وسط الجلسة
    await vaultUpdateUi();
    $("vault-status").textContent = t("vaultEnabledMsg") + (migrated ? ` (${migrated})` : "");
  } catch (e) {
    $("vault-status").textContent = t("vaultBad") + " — " + (e && e.message || "");
  }
});
const vaultLockBtn = $("vault-lock-btn");
if (vaultLockBtn) vaultLockBtn.addEventListener("click", async () => {
  try { await vaultMigrateIn(); } catch { /* اللحاق الجديد اختياري */ }
  YijVault.lock();
  await vaultUpdateUi();
});

// ===== F6-ت17: إعدادات قفل التطبيق (ثلاثة رموز) =====
async function updateAppLockUi() {
  if (typeof YijAppLock === "undefined") return;
  try {
    YijAppLock.useIdb();
    const st = await YijAppLock.status();
    const on = !!(st && st.configured);
    $("applock-setup").classList.toggle("hidden", on);
    $("applock-disable-btn").classList.toggle("hidden", !on);
    $("applock-status").textContent = t(on ? "applockOn" : "applockOff");
  } catch { /* */ }
}
const applockEnableBtn = $("applock-enable-btn");
if (applockEnableBtn) applockEnableBtn.addEventListener("click", async () => {
  try {
    YijAppLock.useIdb();
    const ok = await YijAppLock.enable({
      real: $("applock-real").value,
      decoy: $("applock-decoy").value,
      wipe: $("applock-wipe").value,
    });
    if (ok === false) throw new Error("already enabled");
    for (const id of ["applock-real", "applock-decoy", "applock-wipe"]) $(id).value = "";
    $("applock-status").textContent = "✓ " + t("applockOn");
    updateAppLockUi();
  } catch { $("applock-status").textContent = "✗ " + t("applockWeak"); }
});
const applockDisableBtn = $("applock-disable-btn");
if (applockDisableBtn) applockDisableBtn.addEventListener("click", async () => {
  const pin = prompt(t("applockAskReal"));
  if (!pin) return;
  try {
    YijAppLock.useIdb();
    const ok = await YijAppLock.disable(pin);
    if (ok) updateAppLockUi();
    else $("applock-status").textContent = "✗ " + t("lockWrongPin");
  } catch { $("applock-status").textContent = "✗ " + t("lockWrongPin"); }
});

$("close-settings").addEventListener("click", () => $("settings-modal").classList.add("hidden"));
$("security-details").addEventListener("toggle", (e) => {
  if (e.target.open) loadSecurityPanel();
});
$("safety-btn").addEventListener("click", openSafety);
$("safety-close").addEventListener("click", closeSafety);
$("safety-scan").addEventListener("click", scanSafetyQr);
$("safety-verify").addEventListener("click", () => verifyPeerKey($("safety-manual").value));
$("safety-manual").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); verifyPeerKey($("safety-manual").value); } });
$("theme-select").addEventListener("change", (e) => {
  document.documentElement.dataset.theme = e.target.value;
  localStorage.setItem("yijeeb_theme", e.target.value);
});
// PDPL: حذف الحساب الذاتي — الخادمي جاهز (DELETE /api/account) والواجهة هنا
$("acc-del-btn").addEventListener("click", async () => {
  const pass = $("acc-del-pass").value;
  if (!confirm(t("accDelConfirm"))) return;
  try {
    await api("/api/account", { method: "DELETE", body: JSON.stringify({ password: pass }) });
    // v4-د11: الحق المحلي في المحو (PDPL) — بقايا الهوية والمفاتيح على الجهاز تموت مع الحساب
    try { if (typeof YijAppLock !== "undefined" && YijAppLock.wipeAll) await YijAppLock.wipeAll(); } catch { /* */ }
    alert(t("accDelDone"));
    leaveApp();
  } catch (e) {
    $("acc-del-status").textContent = t("accDelFail") + (e && e.message ? e.message : "");
  }
});
$("pass-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("pass-msg").textContent = "";
  try {
    const r = await api("/api/auth/change-password", {
      method: "POST",
      body: JSON.stringify({ oldPassword: $("old-pass").value, newPassword: $("new-pass").value }),
    });
    // إصلاح H-05: الخادم يرفع token_version فتُبطَل كل الجلسات القديمة — خروج فوري وإعادة دخول
    $("pass-msg").textContent = "✓ " + t(r.relogin ? "passRelogin" : "passChanged");
    $("old-pass").value = ""; $("new-pass").value = "";
    if (r.relogin) setTimeout(() => leaveApp(), 1800);
  } catch (err) { $("pass-msg").textContent = "✗ " + trError(err.message); }
});
$("push-btn").addEventListener("click", async () => {
  try {
    const perm = await Notification.requestPermission();
    if (perm !== "granted") throw new Error("denied");
    const reg = await navigator.serviceWorker.register("/sw.js");
    await navigator.serviceWorker.ready;
    const { publicKey } = await api("/api/push/vapid-public");
    let sub = await reg.pushManager.getSubscription();
    if (!sub) {
      sub = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: YijUtil.urlB64ToUint8Array(publicKey),
      });
    }
    await api("/api/push/subscribe", { method: "POST", body: JSON.stringify({ subscription: sub.toJSON() }) });
    $("push-btn").textContent = "✓ " + t("pushOnOk");
  } catch { alert(t("pushErr")); }
});

// ===== CALLS (WebRTC — الوسائط مشفرة DTLS-SRTP بين الطرفين مباشرة) =====
// إصلاح L-10: TURN/STUN من الخادم (self-host) عبر /api/rtc/config — بلا خدمات عامة ثابتة
let rtcConfig = null;
async function getIceServers() {
  if (rtcConfig) return rtcConfig;
  try {
    const r = await api("/api/rtc/config");
    if (r && Array.isArray(r.iceServers) && r.iceServers.length) {
      rtcConfig = r.iceServers;
      return rtcConfig;
    }
  } catch { /* fallback أدناه */ }
  // KWAEN-4 (FE-003): فشل مغلق — كان يسقط إلى stun:stun.cloudflare.com (طرف ثالث يرى
  // IP المستخدم) مخالفًا ادعاء «صفر أطراف ثالثة». بلا خوادم ICE ذاتية: المكالمات مقيدة
  // بالشبكة المحلية/متعطلة بدل تسريب هوية الشبكة لخدمة خارجية.
  rtcConfig = [];
  return rtcConfig;
}
const call = { pc: null, role: null, peerId: 0, video: false, local: null, pendingOffer: null,
  ringT: null, audioCtx: null, durT: null, timeout: null, accepted: false, connected: false, remoteSASfp: null, restarted: false,
  e2eeAttempted: false, mediaMv: null }; // mediaMv: null = إشارة الطرف لم تصل، 0 = قديم، ≥2 = مفاتيح لكل مكالمة
// F4-ت28: إبقاء الشاشة مضاءة أثناء المكالمة (Screen Wake Lock API)
let wakeLockSentinel = null;
async function acquireWakeLock() {
  try {
    if (navigator.wakeLock && !wakeLockSentinel) {
      wakeLockSentinel = await navigator.wakeLock.request("screen");
      wakeLockSentinel.addEventListener("release", () => { wakeLockSentinel = null; });
    }
  } catch { /* غير مدعوم */ }
}
function releaseWakeLock() {
  try { if (wakeLockSentinel) { wakeLockSentinel.release().catch(() => {}); wakeLockSentinel = null; } } catch { /* */ }
}

function showCallUI(mode, name, statusKey) {
  $("call-ui").classList.remove("hidden");
  $("call-ui").classList.toggle("active", mode === "active");
  $("call-name").textContent = name || "";
  $("call-status").textContent = statusKey ? t(statusKey) : "";
  $("call-avatar").textContent = (name || "?").slice(0, 2).toUpperCase();
  $("call-avatar").style.background = YijUtil.avColor(name || "?");
  $("call-accept").classList.toggle("hidden", mode !== "incoming");
  $("call-cam").classList.toggle("hidden", !call.video || mode === "incoming");
}

// المرحلة 3-ت6 (تقييم): تسخين AudioContext بإيماءة أولى — الرنين يعمل فورًا
// على متصفحات سياسة التشغيل التلقائي بدل إنشاء سياق معلّق لحظة الرنين
let ringCtx = null;
function ensureRingCtx() {
  if (!ringCtx) { try { ringCtx = new (window.AudioContext || window.webkitAudioContext)(); } catch { ringCtx = null; } }
  if (ringCtx && ringCtx.state === "suspended") ringCtx.resume().catch(() => {});
  return ringCtx;
}
document.addEventListener("pointerdown", () => ensureRingCtx(), { once: true, passive: true });

function startRing(mode) {
  stopRing();
  try {
    call.audioCtx = ensureRingCtx();
    if (!call.audioCtx) return;
    const beep = (freq, dur, at) => {
      const o = call.audioCtx.createOscillator(), g = call.audioCtx.createGain();
      o.type = "sine"; o.frequency.value = freq;
      g.gain.setValueAtTime(0.0001, at);
      g.gain.exponentialRampToValueAtTime(0.15, at + 0.03);
      g.gain.exponentialRampToValueAtTime(0.0001, at + dur);
      o.connect(g).connect(call.audioCtx.destination);
      o.start(at); o.stop(at + dur + 0.05);
    };
    const tick = () => {
      const t0 = call.audioCtx.currentTime + 0.05;
      if (mode === "in") { beep(784, 0.32, t0); beep(784, 0.32, t0 + 0.5); }
      else beep(440, 1.0, t0);
    };
    tick();
    call.ringT = setInterval(tick, mode === "in" ? 2600 : 3200);
  } catch {}
}
function stopRing() {
  clearInterval(call.ringT); call.ringT = null;
  call.audioCtx = null; // السياق يبقى مُسخّنًا عالميًا — لا نغلقه حتى يرن التالي فورًا
}

function showLocalPip() {
  if (call.video && call.local) $("local-video").srcObject = call.local;
}

function newPC(iceServers) {
  const pc = new RTCPeerConnection({ iceServers });
  pc.onicecandidate = (e) => {
    if (e.candidate) state.socket.emit("call:ice", { to: call.peerId, candidate: e.candidate.toJSON() });
  };
  pc.ontrack = (e) => {
    $("remote-video").srcObject = e.streams[0];
    // F4-ت28: PiP تلقائي للفيديو الوارد أثناء المكالمة (إن دعمه المتصفح)
    try {
      const v = $("remote-video");
      if (document.pictureInPictureEnabled && !document.pictureInPictureElement
          && e.streams[0] && e.streams[0].getVideoTracks().length) {
        if (v.requestPictureInPicture) v.requestPictureInPicture().catch(() => {});
      }
    } catch { /* PiP غير مدعوم */ }
  };
  pc.onconnectionstatechange = () => {
    if (pc.connectionState === "connected") onCallConnected();
    else if (pc.connectionState === "failed") {
      // المرحلة 3-ت6 (تقييم): ICE Restart قبل التخلي — المتصل يعيد التفاوض مرة، والمستقبِل ينتظر
      if (!call.restarted && call.connected && call.role === "caller") {
        call.restarted = true;
        try {
          pc.restartIce();
          pc.createOffer({ iceRestart: true }).then(async (o) => {
            await pc.setLocalDescription(o);
            state.socket.emit("call:renegotiate", { to: call.peerId, offer: pc.localDescription });
          }).catch(() => { endCallLocal(); flashStatus(t("callFailed")); });
        } catch { endCallLocal(); flashStatus(t("callFailed")); }
      } else {
        endCallLocal(); flashStatus(t("callFailed"));
      }
    }
  };
  return pc;
}

// ===== التقنية 4: طبقة تشفير إضافية على إطارات الوسائط (E2EE فوق DTLS-SRTP) =====
// المفتاح مشتق من سر ECDH مع الطرف (المفتاح العام من محادثة DM) — الخادم
// يمرر إشارات فقط ولا يرى الإطارات، وحتى وسيط DTLS لا يفكها.
// درس المراجعة 2026-12-16: مفاتيح لكل مكالمة — nonce من الطرفين يدخل ملح HKDF،
// فلا تكرار IV عبر المكالمات ولو تكرر السر الخام بمفاتيح ثابتة.
let mediaE2EE = null;
let mediaSAS = null; // ت21: {code, fp} — الرمز للعرض والمقارنة، البصمة فقط تعبر الإشارات
function newMediaNonce() {
  const b = crypto.getRandomValues(new Uint8Array(32));
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join(""); // hex-64
}
async function attachMediaE2EE(pc) {
  try {
    const conv = state.convs.find((c) => c.type === "dm" && c.peerId === call.peerId);
    const peerPub = (conv && conv.peerPublicKey) || null;
    if (!peerPub || !state.myKeys || typeof YijMedia === "undefined") return;
    // درس المراجعة 2026-12-17: العلم يُرفع بمجرد نيّة طبقة الإطارات — فتظهر شارة
    // «DTLS فقط» الصادقة في المتصفحات بلا Insertable Streams (كانت الشارة تخفى
    // لأن supported() كان يُرجع true على ScriptTransform بلا ربط فعلي، فيظهر
    // رمز SAS توهمًا أن الإطارات مشفرة بينما attach لم يربط شيئًا).
    call.e2eeAttempted = true;
    if (!YijMedia.supported(pc)) { mediaE2EE = null; mediaSAS = null; return; }
    const raw = await YijCrypto.deriveSharedBits(state.myKeys.privateKey, peerPub);
    // ت21: SAS من السر نفسه — يُشتق محليًا ولا يُرسل؛ فشله لا يمنع طبقة الإطارات
    try { mediaSAS = await YijMedia.deriveSAS(raw); } catch { mediaSAS = null; }
    // مفاتيح لكل مكالمة كوعد: تُحسم عند وصول nonce الطرف (مع الإجابة/القبول).
    // الإطارات لا تجري قبل اكتمال ICE أصلًا، فالانتظار لا يؤخر أي إطار حقيقي.
    const keysP = (async () => {
      // انتظار إشارة الطرف (العرض/الإجابة تحمل mv وmn معًا) — لا مؤقّت أعمى:
      // كان انتظار 6 ثوانٍ يخفض مفاتيح المتصل إلى v1 إذا قبِل المستقبل بعد 6 ثوانٍ
      // (رنين بشري عادي) ⇒ ملح فارغ لدى المتصل ومفاتيح لكل مكالمة لدى المستقبل
      // ⇒ تعارض مفاتيح ومكالمة صامتة ميتة. الإطارات لا تجري قبل اكتمال الإشارات أصلًا.
      for (let i = 0; i < 900 && call.mediaMv === null; i++) await new Promise((r) => setTimeout(r, 50)); // ≤45 ثانية (سقف الرنين)
      // عقد fail-closed: طلب mv:2 مع غياب/فساد nonce مستحيل من مرسل مشروع
      // (العميل الجديد يرسل hex-64 دائمًا، والقديم لا يرسل شيئًا) — رمي لا خفض.
      if (call.mediaMv >= 2 && !call.remoteNonce) {
        throw new Error("طرف أعلن mv:2 دون nonce صالح — رفض الخفض الصامت لمفاتيح الوسائط");
      }
      return YijMedia.deriveKeys(raw, {
        callerNonce: call.role === "caller" ? call.mediaNonce : call.remoteNonce,
        calleeNonce: call.role === "caller" ? call.remoteNonce : call.mediaNonce,
      });
    })();
    // فشل تفاوض المفاتيح لا يُبتلع: تُسقط كل الإطارات فعلًا — إنهاء المكالمة بلطف بدل تعليق صامت
    keysP.catch(() => { try { flashStatus("فشل تفاوض مفاتيح الوسائط — إنهاء المكالمة"); endCall(true); } catch { /* لا شيء إضافي */ } });
    mediaE2EE = YijMedia.createMediaE2EE({ role: call.role, keys: keysP });
    const wired = YijMedia.attach(pc, mediaE2EE);
    // لا شارة نجاح بلا نقطة مربوطة فعلًا — attach يعيد عدد المسارات المربوطة
    if (!wired) { mediaE2EE = null; mediaSAS = null; }
  } catch { mediaE2EE = null; mediaSAS = null; /* بلا طبقة إضافية — تبقى DTLS-SRTP الأصلية */ }
}

async function startCall(video) {
  if (call.pc || !state.activeConv || state.activeConv.type !== "dm" || !state.activeConv.peerId) return;
  call.role = "caller"; call.peerId = state.activeConv.peerId; call.video = !!video;
  call._log = { peer: call.peerId, name: convTitle(state.activeConv), dir: "out", video: !!video, at: Date.now() }; // G-3
  call._connectedAt = null;
  try {
    call.local = await navigator.mediaDevices.getUserMedia({ audio: true, video: video ? { facingMode: "user" } : false });
  } catch { resetCall(); return alert(t("callDenied")); }
  showCallUI("outgoing", convTitle(state.activeConv), "ringing");
  showLocalPip();
  startRing("out");
  const iceServers = await getIceServers();
  const pc = newPC(iceServers); call.pc = pc;
  call.local.getTracks().forEach((tr) => pc.addTrack(tr, call.local));
  call.mediaNonce = newMediaNonce(); call.remoteNonce = null; call.mediaMv = null; // مفاتيح لكل مكالمة — إشارة الطرف (mv) لم تصل بعد
  attachMediaE2EE(pc); // التقنية 4
  try {
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    state.socket.emit("call:offer", { to: call.peerId, offer: pc.localDescription, video: call.video, sas: mediaSAS && mediaSAS.fp, mn: call.mediaNonce, mv: 2 }); // mv:2 = إعلان مفاتيح لكل مكالمة
  } catch { endCallLocal(); return flashStatus(t("callFailed")); }
  clearTimeout(call.timeout);
  call.timeout = setTimeout(() => endCall(true), 45000);
}

function onIncomingCall({ from, name, offer, video, sas, mn, mv }) {
  if (call.pc) return;
  call.role = "callee"; call.peerId = from; call.video = !!video;
  call._log = { peer: from, name: name || "—", dir: "in", video: !!video, at: Date.now() }; // G-3
  call._connectedAt = null;
  call.pendingOffer = offer; call.accepted = false; call.connected = false;
  // إصدار مفاتيح الوسائط من الطرف المتصل + nonce صارم: hex-64 حصرًا — القيمة
  // المشوهة تُنزَّل إلى null (لا تُقبل كنص أعمى) والتحقق mv:2 في المفاتيح يرفض المزيج المستحيل
  call.mediaMv = (typeof mv === "number" && mv >= 2) ? mv : 0;
  call.remoteNonce = (typeof mn === "string" && /^[0-9a-fA-F]{64}$/.test(mn)) ? mn : null; // nonce المتصل — لمفاتيح المكالمة
  call.mediaNonce = null;
  call.remoteSASfp = sas || null; // ت21: بصمة الطرف المتصل للتحقق الآلي عند الاتصال
  showCallUI("incoming", name || "", call.video ? "incomingVideo" : "incomingAudio");
  startRing("in");
  clearTimeout(call.timeout);
  call.timeout = setTimeout(() => endCall(true), 45000);
}

async function acceptCall() {
  if (!call.pendingOffer || call.accepted) return;
  call.accepted = true;
  stopRing();
  showCallUI("connecting", $("call-name").textContent, "callConnecting");
  try {
    call.local = await navigator.mediaDevices.getUserMedia({ audio: true, video: call.video ? { facingMode: "user" } : false });
  } catch { endCall(true); return flashStatus(t("callDenied")); }
  const iceServers = await getIceServers();
  const pc = newPC(iceServers); call.pc = pc;
  call.local.getTracks().forEach((tr) => pc.addTrack(tr, call.local));
  call.mediaNonce = newMediaNonce(); // مفاتيح لكل مكالمة — nonce المستقبل يذهب مع الإجابة
  attachMediaE2EE(pc); // التقنية 4
  try {
    await pc.setRemoteDescription(call.pendingOffer);
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    state.socket.emit("call:answer", { to: call.peerId, answer: pc.localDescription, sas: mediaSAS && mediaSAS.fp, mn: call.mediaNonce, mv: 2 }); // mv:2 = إعلان مفاتيح لكل مكالمة
  } catch { endCall(true); return flashStatus(t("callFailed")); }
  showLocalPip();
}

async function onCallAnswered({ from, answer, sas, mn, mv }) {
  if (call.role !== "caller" || call.peerId !== from || !call.pc) return;
  if (call.pc.signalingState === "stable") return;
  if (sas) call.remoteSASfp = sas; // ت21: بصمة المستقبل
  call.mediaMv = (typeof mv === "number" && mv >= 2) ? mv : 0; // إصدار المستقبل — يفك انتظار الإشارة في المفاتيح
  call.remoteNonce = (typeof mn === "string" && /^[0-9a-fA-F]{64}$/.test(mn)) ? mn : null; // nonce المستقبل — تُحسم مفاتيح المكالمة
  clearTimeout(call.timeout);
  stopRing();
  try { await call.pc.setRemoteDescription(answer); }
  catch { endCallLocal(); flashStatus(t("callFailed")); }
}

async function onCallIce({ from, candidate }) {
  if (call.peerId !== from || !call.pc) return;
  try { await call.pc.addIceCandidate(candidate); } catch {}
}

// المرحلة 3-ت6 (تقييم): استقبال إعادة التفاوض — جواب فوري على نفس الـpc الحي
async function onCallRenegotiate({ from, offer }) {
  if (call.peerId !== from || !call.pc || !call.connected) return;
  try {
    await call.pc.setRemoteDescription(offer);
    const answer = await call.pc.createAnswer();
    await call.pc.setLocalDescription(answer);
    state.socket.emit("call:answer", { to: call.peerId, answer: call.pc.localDescription, sas: mediaSAS && mediaSAS.fp });
  } catch { endCallLocal(); flashStatus(t("callFailed")); }
}

function onCallConnected() {
  if (!call.pc || call.connected) return;
  call.connected = true;
  call._connectedAt = Date.now(); // G-3: بداية المدة الفعلية للمكالمة
  acquireWakeLock().catch(() => {}); // F4-ت28: إبقاء الشاشة مضاءة أثناء المكالمة
  stopRing(); clearTimeout(call.timeout);
  showCallUI("active", $("call-name").textContent);
  updateCallSAS(); // ت21: عرض رمز التحقق عند بدء المكالمة الفعلية
  let s = 0;
  $("call-status").textContent = YijUtil.fmtDur(0);
  clearInterval(call.durT);
  call.durT = setInterval(() => { s++; $("call-status").textContent = "● " + YijUtil.fmtDur(s); }, 1000);
}

function endCallLocal() { resetCall(); }

// ت21: عرض رمز التحقق أثناء المكالمة — قرار UX الموثق: كتلة مدمجة دائمة داخل
// لوحة المكالمة (وليس شاشة مستقلة) مع زر إخفاء؛ ✓ آلي عند تطابق البصمتين،
// ⚠ عند اختلافهما (قارن الرمزين بصريًا)، وبلا شارة لعميل قديم (نافذة توافق).
function updateCallSAS() {
  const box = $("call-sas");
  if (!box) return;
  // M3.4: التراجع الرشيق مرئي — طبقة الإطارات غير متاحة (متصفح بلا Insertable
  // Streams) = المكالمة مشفرة نقلًا (DTLS-SRTP) فقط، والشارة تُعلن ذلك بصدق؛
  // الطبقة الفعّالة تظهر رمز SAS المتبادل كالمعتاد.
  if (call.connected && (!mediaSAS || !mediaSAS.code)) {
    const legacy = $("call-sas-legacy");
    if (legacy) {
      legacy.textContent = call.e2eeAttempted ? t("callE2eeOff") : "";
      legacy.classList.toggle("hidden", !call.e2eeAttempted);
    }
  }
  if (!call.connected || !mediaSAS || !mediaSAS.code) { box.classList.add("hidden"); return; }
  $("call-sas-code").textContent = mediaSAS.code;
  const badge = $("call-sas-badge");
  const fp = call.remoteSASfp || null;
  if (fp) {
    const match = fp === mediaSAS.fp;
    badge.textContent = match ? "✓" : "⚠";
    badge.className = "sas-badge " + (match ? "ok" : "bad");
    badge.title = t(match ? "sasVerified" : "sasMismatch");
  } else {
    badge.textContent = "";
    badge.className = "sas-badge";
    badge.title = t("sasOldPeer");
  }
  box.classList.remove("hidden");
}

function resetCall() {
  // G-3: إقفال سجل المكالمة — المدة الفعلية، و«فائتة» لما لم يُجب
  if (call._log) {
    const dur = call._connectedAt ? Math.round((Date.now() - call._connectedAt) / 1000) : 0;
    call._log.dur = dur;
    call._log.missed = dur === 0 && (call._log.dir === "in" ? !call.accepted : !call.connected);
    callLogPush(call._log);
    call._log = null;
    call._connectedAt = null;
  }
  stopRing();
  clearTimeout(call.timeout); clearInterval(call.durT);
  if (call.local) call.local.getTracks().forEach((tr) => tr.stop());
  if (call.pc) { try { call.pc.close(); } catch {} }
  call.pc = null; call.role = null; call.peerId = 0; call.video = false;
  call.local = null; call.pendingOffer = null; call.accepted = false; call.connected = false; call.restarted = false;
  call.e2eeAttempted = false; // علم الشارة يُصفّر مع كل مكالمة — لا تسرّب شارة مكالمة سابقة
  call.remoteNonce = null; call.mediaMv = null; // مفاتيح الوسائط: nonce الطرف وإصداره يُصفّران مع كل مكالمة
  mediaE2EE = null; // التقنية 4: تفريغ مفاتيح الوسائط عند الإنهاء
  mediaSAS = null; call.remoteSASfp = null; // ت21: تفريغ رمز التحقق وبصمة الطرف
  $("call-sas").classList.add("hidden");
  releaseWakeLock(); // F4-ت28: تحرير قفل الشاشة عند إنهاء المكالمة
  $("call-ui").classList.add("hidden");
  $("call-ui").classList.remove("active");
  $("remote-video").srcObject = null;
  $("local-video").srcObject = null;
  $("call-mute").textContent = "🎤"; $("call-mute").classList.remove("off");
  $("call-cam").textContent = "🎥"; $("call-cam").classList.remove("off");
  $("call-cam").classList.add("hidden");
  $("call-accept").classList.add("hidden");
}

function endCall(notify = true) {
  const { role, peerId, connected, accepted } = call;
  if (notify && peerId && state.socket && state.socket.connected) {
    if (role === "callee" && !accepted) state.socket.emit("call:reject", { to: peerId });
    else if (role === "caller" && !connected) state.socket.emit("call:cancel", { to: peerId });
    else state.socket.emit("call:end", { to: peerId });
  }
  resetCall();
}

// حاجز أمني مرئي مستمر — يظهر عند أي إرسال خارج المسار المشفر المزدوج
// أو عند فشل حفظ حالة الرتشة محليًا (يرفع TYB-9 الحدث، وهنا نعرضه للمستخدم)
function showSecWarn(msg) {
  let el = document.getElementById("sec-warn");
  if (!el) {
    el = document.createElement("div");
    el.id = "sec-warn";
    el.setAttribute("role", "alert");
    el.style.cssText = "position:fixed;inset-inline:0;bottom:0;z-index:9999;background:#B45309;color:#fff;padding:.7rem 1rem;font-size:.9rem;line-height:1.7;display:flex;gap:.75rem;align-items:center;box-shadow:0 -2px 8px rgba(0,0,0,.25)";
    const span = document.createElement("span");
    span.id = "sec-warn-text";
    const x = document.createElement("button");
    x.textContent = "\u2715";
    x.setAttribute("aria-label", "إغلاق التنبيه");
    x.style.cssText = "flex:none;background:rgba(255,255,255,.2);border:0;color:#fff;font-size:1rem;padding:.2rem .55rem;border-radius:6px;cursor:pointer";
    x.addEventListener("click", () => { el.hidden = true; });
    el.appendChild(span); el.appendChild(x);
    document.body.appendChild(el);
  }
  el.querySelector("#sec-warn-text").textContent = msg;
  el.hidden = false;
}
self.addEventListener("yijeeb:ratchet-storage-error", (ev) => {
  showSecWarn("تنبيه أمني: تعذّر حفظ حالة التشفير المحلية — قد تُفقد رسائل الجلسة عند تحديث الصفحة. أعد فتح المحادثة أو فعِّل الخزنة من الإعدادات. التفصيل: " + ((ev && ev.detail && ev.detail.message) || ""));
});

function flashStatus(msg) {
  $("status").textContent = msg;
  setTimeout(() => {
    if (call.pc) return;
    if (state.activeConv && state.activeConv.type === "dm") updateDmStatus();
    else $("status").textContent = t("connected");
  }, 2600);
}

$("call-mute").addEventListener("click", () => {
  if (!call.local) return;
  const tr = call.local.getAudioTracks()[0];
  if (!tr) return;
  tr.enabled = !tr.enabled;
  $("call-mute").textContent = tr.enabled ? "🎤" : "🔇";
  $("call-mute").classList.toggle("off", !tr.enabled);
});
$("call-cam").addEventListener("click", () => {
  if (!call.local) return;
  const tr = call.local.getVideoTracks()[0];
  if (!tr) return;
  tr.enabled = !tr.enabled;
  $("call-cam").textContent = tr.enabled ? "🎥" : "🚫";
  $("call-cam").classList.toggle("off", !tr.enabled);
});
$("call-accept").addEventListener("click", acceptCall);
$("call-hangup").addEventListener("click", () => endCall(true));
$("call-audio").addEventListener("click", () => startCall(false));
$("call-video").addEventListener("click", () => startCall(true));
$("call-sas-hide").addEventListener("click", () => $("call-sas").classList.add("hidden"));

// ===== BACK / LOGOUT =====
$("back").addEventListener("click", () => {
  endCall(true);
  state.activeConv = null;
  state.activeKey = null;
  state.replyTo = null;
  state.hasMoreMessages = false;
  state.oldestId = null;
  state.envCache.clear();
  $("load-older").classList.add("hidden");
  $("safety-btn").classList.add("hidden");
  $("room-link-btn").classList.add("hidden");
  $("room-rotate-btn").classList.add("hidden");
  const rq = $("room-reqs");
  if (rq) { rq.classList.add("hidden"); rq.innerHTML = ""; }
  $("chat-area").classList.add("hidden");
  $("tabbar").classList.remove("hidden"); // G-2: عودة لشريط النوافذ على آخر نافذة
  showTab(state.currentTab || "chats");
  $("back").classList.add("hidden");
  $("room-avatar").classList.add("hidden");
  $("room-title").textContent = t("appName");
  $("status").textContent = t("connected");
  loadConversations();
});
$("logout").addEventListener("click", leaveApp);

// ===== ت17: بوابة قفل التطبيق — شاشة واحدة للثلاثة، رسالة خطأ واحدة بلا تمييز بين الرموز.
// تعمل قبل أي قراءة بيانات، وتعيد "real"|"decoy"|"wipe" أو null إن لم يكن القفل مفعّلاً.
function appLockGate() {
  return new Promise((resolve) => {
    YijAppLock.status().then((st) => {
      if (!st || !st.configured) return resolve(null);
      const screen = $("lock-screen"), pinEl = $("lock-pin"), errEl = $("lock-error"), form = $("lock-form");
      $("auth").classList.add("hidden"); // لا تُظهر شاشة الحساب خلف البوابة
      screen.classList.remove("hidden");
      pinEl.value = ""; errEl.textContent = "";
      setTimeout(() => { try { pinEl.focus(); } catch { /* */ } }, 60);
      const submit = async (e) => {
        e.preventDefault();
        const pin = pinEl.value;
        if (!pin) return;
        errEl.textContent = "";
        try {
          const mode = await YijAppLock.unlock(pin);
          if (!mode) { errEl.textContent = t("lockWrongPin"); pinEl.value = ""; return; }
          form.removeEventListener("submit", submit);
          screen.classList.add("hidden");
          resolve(mode);
        } catch (err) {
          errEl.textContent = String(err && err.message) === "locked out"
            ? t("lockWait") + (err.until ? " " + new Date(err.until).toLocaleTimeString() : "")
            : t("lockWrongPin");
          pinEl.value = "";
        }
      };
      form.addEventListener("submit", submit);
    }).catch(() => resolve(null));
  });
}

// ===== BOOT =====
(async function boot() {
  // ت17: بوابة القفل أولًا — قبل أي قراءة للجلسة أو المفاتيح
  let lockMode = null;
  try {
    if (typeof YijAppLock !== "undefined") {
      YijAppLock.useIdb();
      lockMode = await appLockGate();
    }
  } catch { lockMode = null; }
  if (lockMode === "wipe") {
    // رمز المسح: محو فوري لكل البيانات المحلية ثم إعادة تحميل — بلا استرداد (سلوك مقصود)
    try { await YijAppLock.wipeAll(); } catch { /* */ }
    location.reload();
    return;
  }
  if (lockMode === "decoy") {
    // الجلسة المخادعة: قاعدة تخزين مستقلة تمامًا — لا لمس لبيانات الحساب الحقيقي،
    // والخزنة (خاصة بالحساب الحقيقي) لا تُفتح هنا إطلاقًا
    appScope = "decoy";
    idbDbName = YijAppLock.DECOY_DB;
    state.token = (await idbGet("decoyToken").catch(() => null)) || null;
    state.refresh = (await idbGet("decoyRefresh").catch(() => null)) || null; // YJ-11
  } else {
    // W3 (FE-002): الوصول من sessionStorage أولًا ثم بقايا localStorage للترحيل،
    // والتحديث الحقيقي لم يعد يُقرأ نصًا — الكوكي HttpOnly يحمله والخادم يقبه
    state.token = sessionStorage.getItem("yijeeb_token") || localStorage.getItem("yijeeb_token");
    state.refresh = localStorage.getItem("yijeeb_refresh"); // ترحيل: يُستهلك مرة ثم يُمحى
  }
  if (!state.token) {
    // W3: لا رمز وصول — الكوكي قد يحمل جلسة حية (عودة للتبويب الجديد) أو ترحيل قديم:
    // تجديد صامت أحادي المحاولة قبل عرض شاشة الدخول
    const legacy = appScope === "decoy" ? null : localStorage.getItem("yijeeb_refresh");
    state.refresh = legacy;
    const r = (legacy || appScope !== "decoy") ? await refreshAccessToken() : "dead";
    if (r !== "ok" || !state.token) {
      state.refresh = null;
      clearSessionToken();
      clearRefreshToken();
      return; // شاشة الدخول
    }
  }
  try {
    const { user } = await api("/api/auth/me");
    state.user = user;
    state.myKeys = await loadKeypair();
    const serverPk = user.public_key;
    // إصلاح: مفتاح محلي لا يطابق المفتاح العام للخادم (تدوير من جهاز آخر/جلسة قديمة)
    // لا يصلح لفك الرسائل — نطلب الاستعادة بدل دخول صامت بمفتاح مكسور
    if (state.myKeys && serverPk && state.myKeys.publicKey !== serverPk) {
      // WS-3.2b: جرّب أولًا النقل المشفّر من جهاز آخر قبل مطالبة رمز الاستعادة
      const transferred = await tryDeviceKeyTransfer(serverPk);
      if (!transferred || state.myKeys.publicKey !== serverPk) {
        const restored = await promptRestore(serverPk);
        if (!restored || !state.myKeys || state.myKeys.publicKey !== serverPk) return;
      }
    } else if (!state.myKeys && serverPk) {
      // WS-3.2b: جلسة سارية لكن بلا هوية محلية (IndexedDB مسح / متصفح جديد على
      // نفس الجهاز) — النقل المشفّر يعيد المفاتيح دون أي مطالبة
      await tryDeviceKeyTransfer(serverPk);
    }
    // F5-ت13 + درس المراجعة 2026-12-16: الخزنة افتراضيًا — تُفعَّل تلقائيًا بمفتاح جهاز
    // غير قابل للاستخراج فلا تبقى حالة الرتشة والمفاتيح صريحة في التخزين، بلا عبارة
    // مطالِبة وبلا خطر إقفال. الترقية إلى عبارة صريحة متاحة من زر التفعيل.
    // ت17: في الجلسة المخادعة تُتخطى الخزنة — إنها خاصة بالحساب الحقيقي وفتحها هنا يكسر العزل
    try {
      if (appScope !== "decoy" && typeof YijVault !== "undefined") {
        YijVault.useIdb();
        const configured = await YijVault.isConfigured();
        if (!configured && localStorage.getItem("yijeeb_vault_on") !== "1") {
          // التفعيل الافتراضي — مفتاح جهاز يغلف الرئيسي، بنود الرتشة تهاجر فورًا
          if (await YijVault.enableDevice()) {
            await vaultMigrateIn();
            localStorage.setItem("yijeeb_vault_on", "1");
            localStorage.setItem("yijeeb_vault_mode", "device");
          }
        } else if (vaultActive() && configured) {
          if (!YijVault.isUnlocked()) {
            if ((await YijVault.mode()) === "device") {
              await YijVault.unlockDevice(); // فتح صامت بمفتاح الجهاز
            } else {
              const pass = prompt(t("vaultUnlockPass"));
              if (pass) await YijVault.unlock(pass);
            }
          }
          // v4-ع7: خزنة عبارة رفضت المستخدم فتحها ⇒ لا حالة رتشة مقروءة ولا مفاتيح —
          // المتابعة كانت تعيد تأسيس الخيوط وتكتب الحالة الجديدة نصًا صريحًا. إغلاق صريح.
          if (!YijVault.isUnlocked()) { alert(t("vaultLocked")); leaveApp(); return; }
        }
        // ADR-007: الخزنة هي وعاء الرتشة — الإرباط عند كل إقلاع (v4-ع7) لا مرة واحدة
        await wireRatchetVaultAdapter();
        await vaultUpdateUi();
      }
    } catch { /* الخزنة اختيارية */ }
    if (state.myKeys) await enterApp();
  } catch (err) {
    // إصلاح: لا يُحذف الرمز إلا عند انتهاء الجلسة فعليًا — كان خطأ شبكة عابرًا
    // (خادم مغلق/انقطاع) يخرج المستخدم من حسابه ويبدد جلسته
    const msg = String(err && err.message || "");
    // YJ-11: خروج فعلي ⇒ الزوج كاملًا يمحى (الرمز الميت وحده لم يعد يكفي)
    if (/unauthorized|HTTP 401/i.test(msg)) { clearSessionToken(); clearRefreshToken(); }
    else $("auth-error").textContent = t("connErr");
  }
})();

// W4-م2 (share_target): مشاركة ← يجيب — التقاط عرض إنستغرام/سناب شات عند
// الإقلاع وتجهيزه مسودة عرض داخل الحاوية المشفرة {k:"offer"}. بلا UI جديد
// هذه الموجة (ADR-013): المسودة تُخزن محليًا ليراها تدفق التاجر لاحقًا،
// والبارامترات لا تُرسل للخادم إطلاقًا.
try {
  if (typeof YijOfferCard !== "undefined" && typeof YijOfferCard.parseShareTarget === "function" && typeof window !== "undefined") {
    const shareDraft = YijOfferCard.parseShareTarget(window.location.search || "");
    if (shareDraft) {
      state.offerDraft = shareDraft; // يستهلكه تدفق بطاقة العرض/التاجر في الجلسة نفسها
      try { sessionStorage.setItem("yijeeb:offerDraft", JSON.stringify(shareDraft)); } catch { /* التخزين اختياري */ }
      console.info("yijeeb: share_target offer draft captured");
    }
  }
} catch { /* التقاط المشاركة لا يعطل الإقلاع أبدًا */ }

if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});