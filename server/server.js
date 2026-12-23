const express = require("express");
const http = require("http");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const { Server } = require("socket.io");
const { db, dbPath, stmts, saveMessage, getHistory, getHistoryAfter, stats, ensureRoutingToken } = require("./db");
const { router: authRouter, verifyToken, authRequired, sessionValid, setOnPublicKeyChanged, setOnSessionsRevoked, sessionsRevoked } = require("./auth");
// G-1: الدخول عبر جوجل + الحفظ السحابي المشفر للمراسلات (server/google.js)
const { router: googleRouter, verifyGoogleIdToken } = require("./google"); // KWAEN-4: مسار إعادة المصادقة بالحذف
const aw = require("./aw"); // hardening-r2 م3: كل معالج async يُغلّف — الرفض يذهب إلى errorHandler لا يعلّق الطلب
const { normalizeAddress, verifyEcdsaP256Raw, isValidP256PublicKey } = require("./address");
const security = require("./security");
const { allowOpkIssue } = require("./prekey-guard"); // KWAEN-4 W4 (YJ4-003): حارس استنزاف OPK — نوافذ (زوج/طالب/هدف)
const { acquireInstanceLease } = require("./instance-lease"); // KWAEN-4 W4 (P1-11): إيجار النسخة الواحدة
const mfaGuard = require("./mfa-guard"); // تنظيف دوري لخريطة محاولات 2FA (ث2: clearExpired كان بلا مستدعٍ)
const push = require("./push");
const metrics = require("./metrics");
const rtc = require("./rtc");
const twa = require("./twa");
const alerts = require("./alerts");
const scaling = require("./scaling"); // ADR-010 ت1/ت2: التوسع الأفقي الاختياري خلف REDIS_URL
const { createAgentPurgeQueue } = require("./agent-purge-queue"); // DB-014 (W5.2): طابور محو الوكلاء الدائم

// TYB-11: فهرس مركب لترحيل الجلب التزايدي (WHERE conversation_id = ? AND id > ?)
// — يخدم getHistoryAfter في الباكفيل ت9-ج بدل مسح كامل للمحادثة
db.exec("CREATE INDEX IF NOT EXISTS idx_messages_conv_id ON messages(conversation_id, id)");

push.init();

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  // إصلاح N-02 (مراجعة v2.0): قصر أصل Socket.IO بدل "*" — العميل يُقدّم من الخادم نفسه
  cors: { origin: process.env.ALLOWED_ORIGIN || false, methods: ["GET", "POST"] },
  maxHttpBufferSize: 1e6,
  pingTimeout: 30000,
});

// W3 (مراجعة Gemini + OP-005): بوابة TLS إلزامية اختيارية — YIJEEB_FORCE_TLS=1 يعيد
// توجيه كل http إلى https (مدرك لـx-forwarded-proto خلف الوكيل العكسي الموثق بـTRUST_PROXY)
// ويضيف HSTS على إجابات https. الإنهاء نفسه يبقى على الوكيل (nginx/caddy) — البوابة
// تضمن ألا يقبل التطبيق نفسه حركة http إطلاقًا عند تفعيلها.
app.use((req, res, next) => {
  if (process.env.YIJEEB_FORCE_TLS === "1") {
    const proto = String(req.headers["x-forwarded-proto"] || (req.secure ? "https" : "http")).split(",")[0].trim();
    if (proto === "http") {
      return res.redirect(308, "https://" + String(req.headers.host || "") + req.originalUrl);
    }
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
  next();
});

// P0-03: التحليل الصارم لـTRUST_PROXY (أعداد 0..5 وtrue بمعنى 1) — قيمة شاذة تفشل
// في الإنتاج وتُحذَّر في التطوير، والقيمة الناقصة تحذير إنتاجي واحد، وترويسات
// X-Forwarded-* بلا ثقة تُهمل وتُعدّ في /metrics (xff_untrusted). المنطق كله في
// server/trust-proxy.js مختبَرًا وحدةً وHTTPً (tests/trust-proxy.test.js).
require("./trust-proxy").applyTrustProxy(app);
// المرحلة 3-ت7 (تقييم): معرف طلب + سجل JSON منظّم لمسار /api فقط — بلا محتوى ولا أسرار
app.use((req, res, next) => {
  req.id = crypto.randomUUID();
  res.setHeader("X-Request-Id", req.id);
  if (req.path.startsWith("/api/")) {
    const t0 = Date.now();
    res.on("finish", () => {
      try { console.log(JSON.stringify({ t: new Date().toISOString(), lvl: "info", req: req.id, m: req.method, p: req.path, s: res.statusCode, ms: Date.now() - t0 })); } catch { /* السجل اختياري */ }
    });
  }
  next();
});
app.use(security.securityHeaders);
// F7-ت22: أصول التطبيقات المصغرة (/webxdc/*) تُحمَّل داخل إطارات sandbox بلا
// allow-same-origin — أصلها معتم فيحجب CORP same-origin سكربتاتها. التجاوز
// cross-origin هنا مقصود وموثق: أصول ثابتة عامة بلا أسرار ولا جلسات.
app.use((req, res, next) => {
  if (req.path.startsWith("/webxdc/")) res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
  next();
});
// مراقبة HTTP — عدّادات فقط، لا محتوى
app.use((req, res, next) => {
  metrics.inc("http_requests");
  res.on("finish", () => {
    if (res.statusCode >= 500) metrics.inc("http_5xx");
    else if (res.statusCode >= 400) metrics.inc("http_4xx");
  });
  next();
});
app.use(security.requireJson);
// G-1: مُحلّل النسخة السحابية المشفرة (حتى 8MB) قبل المُحلّل العام — body-parser
// يتخطى الجسم المُحلّل سابقًا (req._body) فلا تعارض ولا ازدواج
app.use("/api/backup/cloud", express.json({ limit: "8mb" }));
app.use(express.json({ limit: "64kb" }));
// TWA (WS-3.1): Digital Asset Links لتطبيق أندرويد — قبل التوجيه الثابت لضمان الأولوية.
// المسار الوحيد لهذا الملف — المعالج في server/twa.js (متغيرات ANDROID_PACKAGE_NAME /
// ANDROID_CERT_FINGERPRINTS). أي تعديل مستقبلي على البيان يمر عبر twa.js واختباراته.
app.get("/.well-known/assetlinks.json", twa.assetLinksHandler);
// إصلاح: لا تخزين عميق للواجهة — إعادة تحقق عبر ETag (304 للملفات دون تغيير).
// كان maxAge:1h يمنع المستخدمين من الحصول على تحديثات الواجهة فور نشرها.
app.use(express.static(path.join(__dirname, "..", "app"), { etag: true, lastModified: true, setHeaders(res, p) {
  // إصلاح M-03: sw.js بلا تخزين إطلاقًا — التخزين ليوم كامل كان يعيق تحديث عامل الخدمة حتى 24 ساعة
  if (p.endsWith("sw.js")) { res.setHeader("Cache-Control", "no-cache"); return; }
  // ملفات الأيقونات والمانيفست يمكن تخزينها يومًا كاملًا (نادرًا ما تتغير)
  if (p.includes(`${path.sep}icons${path.sep}`) || p.endsWith("manifest.json")) {
    res.setHeader("Cache-Control", "public, max-age=86400");
  }
} }));
// مراجعة 2026-12: الخطوط محلية في مجلد fonts/ الجذري — مصدر واحد يخدم الخادم وصفحة الهبوط
// (Vercel ترفض app/ عبر .vercelignore، لذا الخطوط ليست داخل app/)
app.use("/fonts", express.static(path.join(__dirname, "..", "fonts"), { etag: true, maxAge: "1d" }));

// Rate limits
app.use("/api/auth/login", security.authLimiter);
app.use("/api/auth/register", security.authLimiter);
app.use("/api/auth/google", security.authLimiter); // G-1: نفس حد محاولات الدخول
// YJ-11 (ADR-008): تحديث الجلسة يصبح المسار الأكثر تكرارًا على الإطلاق (كل ≈10 دقائق لكل جهاز)
// — حد الدخول الصارم (20/15د) يضرب الأجهزة المشروعة خلف IP مشترك، فالحد هنا أرحب: الرمز نفسه
// يدوّر مرة واحدة ويُكشف أي إساءة بالدوران لا بالعدّ. 600/15د لكل IP كافية لأسرة كاملة وأكثر.
app.use("/api/auth/refresh", security.refreshLimiter);
app.use("/api/", security.apiLimiter);
app.use("/api/attachments", security.uploadLimiter);
app.use("/api/auth", authRouter);
app.use("/api/auth", googleRouter); // G-1: /google/config و /google

// ===== Health + Stats =====
// إصلاح N-10 (مراجعة v2.0): بلا إحصاءات أعمال للعامة — العدود المحمية خلف /api/stats
app.get("/health", (_q, res) => {
  // KWAEN-4 (OP-014): فحص DB رخيص — الحاوية السليمة يجب أن تعني قاعدة قابلة للقراءة،
  // وإلا تفشل healthcheck وتُعاد الحاوية بدل بقاء أخضر فوق قاعدة ميتة
  try { db.prepare("SELECT 1").get(); } catch { return res.status(503).json({ ok: false, app: "yijeeb-chat" }); }
  res.json({ ok: true, app: "yijeeb-chat", uptime: process.uptime() });
});

// P1-5: فحص عميق — سلامة DB، الذاكرة، المساحة، نسبة الأخطاء (محمي بنفس مفتاح /metrics)
app.get("/health/deep", (req, res) => {
  if (!secureKeyCheck(req, "METRICS_KEY")) return res.status(403).json({ error: "forbidden" });
  const report = alerts.collectChecks({ db, dbPath, counters: metrics.counters });
  const failed = report.checks.filter((c) => !c.ok);
  res.json({ ok: failed.length === 0, app: "yijeeb-chat", uptime: process.uptime(), checks: report.checks });
});

// مفاتيح الوصول: ترويسة x-api-key حصرًا — مقارنة ثابتة الزمن دائمًا (جولة 2026-12: بلا استعلام)
function secureKeyCheck(req, envName) {
  const expected = process.env[envName];
  if (!expected) return false;
  // جولة 2026-12 (R2-ث7): الترويسة حصرًا — مفاتيح الوصول في عناوين الاستعلام تتسرب
  // عبر سجلات البروكسي وسجل المتصفح وتقارير الأعطال
  const provided = req.get("x-api-key") || "";
  const a = Buffer.from(String(provided));
  const b = Buffer.from(String(expected));
  if (a.length !== b.length) {
    // مقارنة هدر بزمن ثابت حتى حين يختلف الطول
    crypto.timingSafeEqual(a, a);
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

app.get("/api/stats", (req, res) => {
  if (!secureKeyCheck(req, "STATS_KEY")) return res.status(403).json({ error: "forbidden" });
  res.json(stats());
});

// ===== مراقبة التشغيل (P1-5) — عدّادات مجهولة الهوية =====
app.get("/metrics", (req, res) => {
  if (!secureKeyCheck(req, "METRICS_KEY")) return res.status(403).json({ error: "forbidden" });
  res.json(metrics.snapshot());
});

// ===== إعدادات WebRTC (إصلاح L-10) — TURN/STUN ذاتي من البيئة بلا خدمات عامة ثابتة =====
// مع RTC_TURN_SECRET: اعتماديات TURN REST دورية موقّعة (متطابقة مع coturn --use-auth-secret)
app.get("/api/rtc/config", authRequired, (req, res) => {
  metrics.inc("rtc_configs");
  const { iceServers, mode, expiresAt } = rtc.iceServersFromEnv(req.user.id);
  res.json({ iceServers, mode, ...(expiresAt ? { expiresAt } : {}) });
});

// ===== المرفقات =====
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "..", "data");
const UPLOAD_DIR = path.join(DATA_DIR, "uploads");
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });
const MAX_FILE_SIZE = 30 * 1024 * 1024;
// المرحلة 2 (تقييم): سقف TTL موحّد وحصة تخزين لكل مستخدم — نمو القرص محدود
const MAX_EPHEMERAL_TTL_S = 7 * 24 * 3600; // سقف الزوالية: 7 أيام
const STORAGE_QUOTA_BYTES = Math.max(1, Number(process.env.STORAGE_QUOTA_MB || 500)) * 1024 * 1024;

// WS-X: فحص العضوية قبل قراءة الجسم — كان 30MB يُستهلك من عضو مخترق/غير منتسب
function attachmentMemberGuard(req, res, next) {
  const convId = Number(req.query.conversationId);
  if (!Number.isInteger(convId)) return res.status(400).json({ error: "bad convId" });
  if (!stmts.isMember.get(convId, req.user.id)) return res.status(403).json({ error: "forbidden" });
  req.attachmentConvId = convId;
  next();
}

// W3 (مراجعة Gemini + P1): رفع streaming على القرص — كانت express.raw تضع حتى 30MB
// في RAM لكل طلب متزامن (DoS ذاكرة برفع متوازٍ)، وفحص الحصة كان لحظة واحدة قبل
// الكتابة (سباق TOCTOU بالرفع المتوازي). الحل: بايتات الرفع الجاري محجوزة حيًا
// لكل مستخدم (خريطة إضافية تُحرر في finally)، الكتابة إلى .tmp مؤقت بصلاحية 0600
// من اللحظة الأولى ثم rename ذري، والإدراج بعد الكتابة النهائية — فشل في أي مرحلة
// يمسح كل ما أنتج (لا صف بلا ملف ولا ملف بلا صف ولا RAM مكشوفة).
const inFlightUploadBytes = new Map(); // userId -> بايتات قيد الرفع الآن

app.post(
  "/api/attachments",
  authRequired,
  attachmentMemberGuard,
  aw(async (req, res) => {
    const convId = req.attachmentConvId;
    const uid = req.user.id;
    const contentType = String(req.headers["content-type"] || "");
    if (!contentType.startsWith("application/octet-stream")) {
      return res.status(415).json({ error: "unsupported media type" });
    }
    // طول مُعلن شاذ = رفض فوري قبل استهلاك أي دفعة
    const declaredLen = req.headers["content-length"] ? Number(req.headers["content-length"]) : null;
    if (declaredLen !== null && (!Number.isFinite(declaredLen) || declaredLen < 0 || declaredLen > MAX_FILE_SIZE)) {
      return res.status(declaredLen > MAX_FILE_SIZE ? 413 : 400).json({ error: "bad content-length" });
    }
    const usedNow = stmts.userUsage.get(uid).used;
    const reservedBefore = inFlightUploadBytes.get(uid) || 0;
    if (usedNow + reservedBefore >= STORAGE_QUOTA_BYTES ||
        (declaredLen !== null && usedNow + reservedBefore + declaredLen > STORAGE_QUOTA_BYTES)) {
      return res.status(413).json({ error: "quota exceeded", used: usedNow, quota: STORAGE_QUOTA_BYTES });
    }

    const id = crypto.randomBytes(16).toString("hex");
    const tmpPath = path.join(UPLOAD_DIR, `.tmp-${id}`);
    const finalPath = path.join(UPLOAD_DIR, id + ".bin");
    const out = fs.createWriteStream(tmpPath, { flags: "wx", mode: 0o600 });

    let bytes = 0;
    let reserved = 0;
    let failureStatus = 0;
    let failureError = "";
    const cleanupTmp = () => fs.promises.unlink(tmpPath).catch(() => {});
    const releaseReservation = () => {
      if (!reserved) return;
      const left = Math.max(0, (inFlightUploadBytes.get(uid) || 0) - reserved);
      if (left === 0) inFlightUploadBytes.delete(uid);
      else inFlightUploadBytes.set(uid, left);
      reserved = 0;
    };

    try {
      await new Promise((resolve, reject) => {
        req.on("data", (chunk) => {
          bytes += chunk.byteLength;
          if (bytes > MAX_FILE_SIZE) {
            failureStatus = 413;
            failureError = "file too large";
            out.destroy();
            req.unpipe(out);
            req.resume();
            return reject(new Error(failureError));
          }
          // حصة ذرية: الحجز يضم الدفعة الجديدة قبل قبولها — الرفع المتوازي لا يتجاوز السقف
          const nextReserved = (inFlightUploadBytes.get(uid) || 0) + chunk.byteLength;
          if (usedNow + nextReserved > STORAGE_QUOTA_BYTES) {
            failureStatus = 413;
            failureError = "quota exceeded";
            out.destroy();
            req.unpipe(out);
            req.resume();
            return reject(new Error(failureError));
          }
          inFlightUploadBytes.set(uid, nextReserved);
          reserved += chunk.byteLength;
        });
        req.on("aborted", () => {
          failureStatus = 499;
          failureError = "upload aborted";
          out.destroy();
          reject(new Error(failureError));
        });
        req.on("error", reject);
        out.on("error", reject);
        out.on("finish", resolve);
        req.pipe(out);
      });

      if (bytes === 0) {
        await cleanupTmp();
        return res.status(400).json({ error: "empty body" });
      }
      await fs.promises.rename(tmpPath, finalPath);
      try {
        stmts.insertAttachment.run(id, convId, uid, bytes, Date.now());
      } catch (dbErr) {
        await fs.promises.unlink(finalPath).catch(() => {});
        throw dbErr;
      }
      res.json({ id, size: bytes });
    } catch (err) {
      await cleanupTmp();
      if (res.headersSent) return;
      if (failureStatus === 413) {
        return res.status(413).json({ error: failureError, used: usedNow, quota: STORAGE_QUOTA_BYTES });
      }
      if (failureStatus === 499) return;
      throw err;
    } finally {
      releaseReservation();
    }
  })
);

// تحصين H2: معرف المرفق hex-32 حصرًا — يُرفض قبل أي لمس للسجل أو القرص.
// التخفيف القديم غير مباشر (السجل لن يوجد لمسار عدواني)، وهذا يحصن المستقبل
// ضد أي مسار مستقبلي يُنشئ سجلات بمعرفات خارج التوليد الخادمي (اجتياز مسار)
const ATTACH_ID_RE = /^[a-f0-9]{32}$/;
app.get("/api/attachments/:id", authRequired, aw(async (req, res) => {
  if (!ATTACH_ID_RE.test(String(req.params.id || ""))) return res.status(404).json({ error: "not found" });
  const row = stmts.getAttachment.get(req.params.id);
  if (!row) return res.status(404).json({ error: "not found" });
  if (!stmts.isMember.get(row.conversation_id, req.user.id)) return res.status(403).json({ error: "forbidden" });
  const p = path.resolve(UPLOAD_DIR, req.params.id + ".bin");
  // حاجز الاحتواء (تنبيه CodeQL js/path-injection على هذه الموجة، بوابة أخضر): التعبير
  // النظامي وحده لا يُعتمد حاجزًا في نموذج CodeQL — التطبيع ثم التحقق أن المسار داخل
  // جذر الرفع حصرًا يمنع أي اجتياز حتى لو تغيّر UPLOAD_DIR أو فسد المعرّف مستقبلًا.
  const root = path.resolve(UPLOAD_DIR) + path.sep;
  if (!p.startsWith(root)) return res.status(404).json({ error: "not found" });
  // A4 (مراجعة 2026-12-18): قراءة غير متزامنة بدل existsSync/statSync المتزامنتين —
  // كانتا توقفان حلقة الأحداث لكل مرفق على العقدة الواحدة، والفتح أولًا ثم قياس
  // الحجم على المقبض المقروء نفسه يغلق نافذة TOCTOU بين القياس والقراءة.
  let fh;
  try { fh = await fs.promises.open(p, "r"); }
  catch { return res.status(410).json({ error: "gone" }); }
  try {
    // إصلاح N-06 (مراجعة v2.0): الطول الفعلي من القرص لا من السجل — رفض عدم التطابق
    const st = await fh.stat();
    if (st.size !== row.size_bytes) return res.status(409).json({ error: "size mismatch" });
    res.setHeader("Content-Type", "application/octet-stream");
    res.setHeader("Content-Length", st.size);
    res.setHeader("Cache-Control", "private, max-age=86400");
    await new Promise((resolve, reject) => {
      // القراءة من مقبض الملف المفتوح — autoClose:false والإغلاق في finally حصريًا
      const stream = fs.createReadStream("", { fd: fh.fd, autoClose: false });
      let settled = false;
      const done = (err) => {
        if (settled) return;
        settled = true;
        stream.destroy();
        if (err) reject(err);
        else resolve();
      };
      stream.on("error", done);
      res.on("error", done);
      res.on("finish", () => done());
      // P0 (مراجعة 2026-12-20): قطع العميل منتصف التنزيل يصدر close بلا finish —
      // كان الوعد يعلق فلا يبلغ finally الإغلاق فيتسرب واصف الملف
      res.on("close", () => done());
      stream.pipe(res);
    });
  } finally {
    await fh.close().catch(() => {});
  }
}));

// ===== إطار الوكلاء الخادمي (server/agents) — بوابات: سياسة حتمية ← موافقة ← تنفيذ ← تحقق مستقل ← سجل تدقيق
// يُفعّل افتراضيًا؛ AGENTS_ENABLED=0 لتعطيله كليًا
let agentsRuntime = null;
// DB-014 (W5.2): طابور نية محو الوكلاء — يُنشأ مرة عند الإقلاع بجانب db،
// والصرف الدوري كل 5 دقائق داخل الوحدة نفسها (مؤقت unref)
const agentPurgeQueue = createAgentPurgeQueue({ db, getRuntime: () => agentsRuntime });
if (process.env.AGENTS_ENABLED !== "0") {
  try {
    const { build_runtime } = require("./agents");
    // درس المراجعة 2026-12-16 (تشفير agents.db والصادرات): نفس كلمة مرور الخادم
    // تُمرر للإطار — ذاكرات الوكلاء وملفات التصدير تُشفَّر أثناء السكون عند تفعيلها
    agentsRuntime = build_runtime({ dataDir: DATA_DIR, io, pushModule: push, yijeebDbPath: dbPath, dbPassword: process.env.YIJEEB_DB_PASSWORD || null });
    console.log(`[agents] جاهز — ${Object.keys(agentsRuntime.orchestrator.agents).length} وكلاء · ${agentsRuntime.registry.names().length} أداة`);
    // DB-014: صرف أي نية محو بقيت من تشغيل سابق انهار قبل إتمامها
    const leftPending = agentPurgeQueue.drain();
    if (leftPending > 0) console.warn(`[agents] محو وكلاء معلق بقي في الطابور (${leftPending}) — إعادة محاولة كل 5 دقائق`);
  } catch (e) {
    console.error("[agents] تعذر بناء بيئة الوكلاء:", e.message);
  }
}

// ===== نسخ احتياطي مجدول (P0-4) — يعمل فقط عند تحديد BACKUP_DIR =====
let backupTimer = null;
if (process.env.BACKUP_DIR) {
  const { backupAll } = require("./backup");
  const runBackup = () => {
    try {
      const r = backupAll({
        dataDir: DATA_DIR,
        backupDir: process.env.BACKUP_DIR,
        keep: Number(process.env.BACKUP_KEEP) || 7,
      });
      console.log("[backup]", r.ok ? "ok" : "failed", (r.results || []).map((x) => x.dest || x.error).join(" | "));
    } catch (e) { console.error("[backup]", e.message); }
  };
  setTimeout(runBackup, 10_000).unref();
  backupTimer = setInterval(runBackup, Number(process.env.BACKUP_INTERVAL_MS) || 24 * 3600 * 1000);
  if (backupTimer.unref) backupTimer.unref();
}

// ===== المحادثات =====
// F4-ت4: كل محادثة تحمل رمز توجيه معتمًا خاصًا بهذا المستخدم (يُنشأ بكسل للقدامى)
app.get("/api/conversations", authRequired, (req, res) => {
  const rows = stmts.convList.all(req.user.id, req.user.id, req.user.id, req.user.id, req.user.id);
  for (const r of rows) {
    if (!r.token) {
      try { r.token = ensureRoutingToken(r.id, req.user.id); }
      catch { r.token = null; } // فشل التوليد لا يمنع عرض القائمة — المسار القديم يعمل
    }
  }
  res.json({ conversations: rows });
});

// F4-ت27: فتح محادثة برمز التوجيه من رابط مشارك مباشر — العضوية مفروضة بالتوجيه نفسه
app.get("/api/conversations/by-token/:tk", authRequired, (req, res) => {
  const hit = stmts.resolveRoutingToken.get(String(req.params.tk), req.user.id);
  if (!hit) return res.status(404).json({ error: "not found" });
  const conv = stmts.convById.get(hit.conversation_id);
  if (!conv) return res.status(404).json({ error: "not found" });
  // مراجعة 2026-12-21 (فتح الرمز): استعلام محادثة واحدة محصور بالعضوية — كان
  // يجلب القائمة كاملة (CTE تجميعي على كل محادثات المستخدم) ثم يصفّيها في JS
  // لصف واحد. convListOne من القالب نفسه (convListSql) فلا يمكن أن يتباين شكل
  // الصف مع القائمة، والحالة اليتيمة (رمز محفوظ لعضو أُزيل) تعود {conversation: null} كالسابق
  const row = stmts.convListOne.get(req.user.id, conv.id) || null;
  res.json({ conversation: row });
});

// التقنية 2: عضو يمكن تحديده باسم المستخدم أو بالعنوان المشتق (YJ-…)
function findMember(entry) {
  if (typeof entry !== "string" || !entry) return null;
  const addr = normalizeAddress(entry);
  if (addr) return stmts.findUserByAddress.get(addr);
  return stmts.findUserByUsername.get(entry.trim());
}

app.post("/api/conversations", authRequired, (req, res) => {
  const { type, name, members } = req.body || {};
  if (!["dm", "group", "channel"].includes(type)) return res.status(400).json({ error: "bad type" });
  // إصلاح: تحقق من شكل قائمة الأعضاء — كانت أي قيمة تُكرَّر حرفًا حرفًا
  const memberList = Array.isArray(members)
    ? members.filter((u) => typeof u === "string" && u).slice(0, 50)
    : [];

  const cleanName = typeof name === "string" ? name.trim().slice(0, 80) : null; // جولة 2026-12 (RV-ع10): نوع وسقف
  // v4-ع5: dm = ذاتيّ (بلا أعضاء — محادثة «رسائل للنفس») أو زوجي حصرًا (عضو واحد) —
  // أكثر من عضو يكسر اشتقاق ECDH الثنائي في العميل (كان الحارس اللاحق يمنع الإضافة
  // بعد الإنشاء لا الإنشائية) + إزالة تكرار + معاملة واحدة — كان استثناء منتصف الإدراج
  // (عضو مكرر/قيد PK) يترك محادثة جزئية بلا ROLLBACK
  if (type === "dm" && memberList.length > 1) return res.status(400).json({ error: "dm takes at most one other member" });
  const seenIds = new Set([String(req.user.id)]);
  db.exec("BEGIN");
  try {
    const info = stmts.insertConv.run(type, cleanName, req.user.id, Date.now());
    const cid = info.lastInsertRowid;
    stmts.addMember.run(cid, req.user.id, "owner", Date.now());
    for (const entry of memberList) {
      const u = findMember(entry);
      if (!u) continue;
      // KWAEN-4 (BK-010): توحيد حارس إضافة الأعضاء — DM بلا مفتاح الطرف يُنشأ ثم يفشل اشتقاق ECDH عميلًا
      if (!u.public_key) { db.exec("ROLLBACK"); return res.status(400).json({ error: "member has no public key" }); }
      if (!seenIds.has(String(u.id))) { seenIds.add(String(u.id)); stmts.addMember.run(cid, u.id, "member", Date.now()); }
    }
    db.exec("COMMIT");
    res.json({ id: cid });
  } catch (e) {
    db.exec("ROLLBACK");
    return res.status(500).json({ error: "conversation creation failed" });
  }
});

app.get("/api/conversations/:id/messages", authRequired, (req, res) => {
  if (!stmts.isMember.get(req.params.id, req.user.id)) return res.status(403).json({ error: "forbidden" });
  // ترقيم مؤشري (P0-5): `before` = معرّف أقدم رسالة معروضة — بلا OFFSET
  // ت9-ج: `after` = معرّف آخر رسالة معروضة (باكفيل تصاعدي للعودة بعد انقطاع)
  let before = null, after = null;
  if (req.query.before != null) {
    before = Number(req.query.before);
    if (!Number.isInteger(before) || before <= 0) return res.status(400).json({ error: "bad cursor" });
  }
  if (req.query.after != null) {
    after = Number(req.query.after);
    if (!Number.isInteger(after) || after <= 0) return res.status(400).json({ error: "bad cursor" });
  }
  if (before != null && after != null) return res.status(400).json({ error: "one cursor only" });
  const { messages, hasMore } = after != null
    ? getHistoryAfter(req.params.id, 100, after)
    : getHistory(req.params.id, 100, before);
  res.json({ messages, hasMore });
});

app.get("/api/conversations/:id/members", authRequired, (req, res) => {
  if (!stmts.isMember.get(req.params.id, req.user.id)) return res.status(403).json({ error: "forbidden" });
  res.json({ members: stmts.membersOf.all(req.params.id) });
});

// F5-ت9-ب: مفاتيح أجهزة الطرف الآخر في DM — لتغليف مفتاح الرسالة لكل جهاز
// (fan-out بجلسة ECDH مستقلة لكل جهاز). الحد الأدنى من المعلومات فقط:
// id + مفتاح عام — بلا أسماء ولا منصات، وللـDM وللعضو نفسه حصرًا.
app.get("/api/conversations/:id/devices", authRequired, (req, res) => {
  const conv = stmts.convById.get(req.params.id);
  if (!conv) return res.status(404).json({ error: "not found" });
  if (!stmts.isMember.get(req.params.id, req.user.id)) return res.status(403).json({ error: "forbidden" });
  if (conv.type !== "dm") return res.status(400).json({ error: "dm only" });
  const rows = db.prepare(
    `SELECT d.id, d.device_public_key AS pk, d.device_pq_key AS pqk FROM devices d
     JOIN conversation_members cm ON cm.user_id = d.user_id
     WHERE cm.conversation_id = ? AND cm.user_id != ? AND d.revoked_at IS NULL
       AND d.device_public_key IS NOT NULL
     ORDER BY d.last_seen_at DESC LIMIT 12`
  ).all(req.params.id, req.user.id);
  res.json({ devices: rows });
});

app.post("/api/conversations/:id/members", authRequired, (req, res) => {
  const { username } = req.body || {};
  if (!username) return res.status(400).json({ error: "username required" });
  const role = stmts.memberRole.get(req.params.id, req.user.id);
  if (!role || !["owner", "admin"].includes(role.role)) return res.status(403).json({ error: "not allowed" });

  // جولة 2026-12 (RV-ع4): الـDM ثنائي بالبنية — إضافة طرف ثالث تكسر اشتقاق ECDH الثنائي في العميل
  const convOfAdd = stmts.convById.get(req.params.id);
  if (convOfAdd && convOfAdd.type === "dm") return res.status(400).json({ error: "dm is pairwise" });

  const target = findMember(username);
  if (!target) return res.status(404).json({ error: "user not found" });
  if (!target.public_key) return res.status(400).json({ error: "target has no public key" });
  if (stmts.isMember.get(req.params.id, target.id)) return res.status(409).json({ error: "already a member" });

  stmts.addMember.run(req.params.id, target.id, "member", Date.now());
  // KWAEN-4 (DB-006): كل تغيّر عضوية يرفع الإصدار — العضو الجديد بلا مفتاح، والعلم يجبر
  // أول مشرف يفتح المحادثة على اللف بدل بقاء «مفتوحة على إصدار لا يراه العضو الجديد»
  stmts.setKeyRotationPending.run(1, req.params.id);
  io.to("conv:" + req.params.id).emit("member:added", { conversationId: Number(req.params.id), userId: target.id, username: target.username }); // جولة 2026-12 (RV-ع5): conversationId في بث الغرفة — كان علاج المفتاح الحي عند المشرفين ميتًا بلا هويته
  // المرحلة 3 (تقييم): العضو المضاف ليس في غرفة المحادثة بعد — نسخة مباشرة له ليعالج مفتاحه فورًا
  emitToUser(target.id, "member:added", { conversationId: Number(req.params.id), userId: target.id, username: target.username });
  res.json({ ok: true, member: { id: target.id, username: target.username, public_key: target.public_key, address: target.address } });
});

app.delete("/api/conversations/:id/members/:userId", authRequired, (req, res) => {
  const role = stmts.memberRole.get(req.params.id, req.user.id);
  if (!role || !["owner", "admin"].includes(role.role)) return res.status(403).json({ error: "not allowed" });
  const targetId = Number(req.params.userId);
  if (!Number.isInteger(targetId) || targetId <= 0) return res.status(400).json({ error: "bad user id" });
  if (targetId === req.user.id) return res.status(400).json({ error: "cannot remove self" });
  // إصلاح: مالك المحادثة لا يُزيل من عضويتها — كان مدير آخر يستطيع تجريد المنشئ من الوصول
  const conv = stmts.convById.get(req.params.id);
  if (conv && conv.owner_id === targetId) return res.status(403).json({ error: "owner cannot be removed" });
  // المرحلة 3 (تقييم): هرمية الأدوار — لا إزالة لمالك دوريًا، ومشرف لا يزيل مشرفًا
  const targetRole = stmts.memberRole.get(req.params.id, targetId);
  if (!targetRole) return res.status(404).json({ error: "not a member" });
  if (targetRole.role === "owner") return res.status(403).json({ error: "owner cannot be removed" });
  if (role.role === "admin" && targetRole.role === "admin") return res.status(403).json({ error: "admins cannot remove admins" });
  // KWAEN-4 (DB-005/BK-004): الذرية — كانت 4 عبارات متتالية بلا معاملة، فشل منتصفها
  // يترك عضوًا مزالًا بلا محو ملفوفاته أو علم تدوير مفقود في مسار أمني بالذات
  db.exec("BEGIN");
  try {
    stmts.removeMember.run(req.params.id, targetId);
    stmts.deleteGroupKeyForUser.run(req.params.id, targetId);
    stmts.deleteKeyVersionsForUser.run(req.params.id, targetId); // تقليل الاحتفاظ — ملفوفات غير عضو لا تُخدَم أصلًا
    // الجولة البحثية (درس MLS RFC 9420 / Sender-Keys): المُزال كان يعرف المفتاح الحالي —
    // العلم يضمن أن أول مشرف يفتح المحادثة يلف إصدارًا جديدًا حتى بلا مشرف متصل لحظة الإزالة
    stmts.setKeyRotationPending.run(1, req.params.id);
    db.exec("COMMIT");
  } catch (e) {
    db.exec("ROLLBACK");
    return res.status(500).json({ error: "member removal failed" });
  }
  // درس المراجعة 2026-12-16 (العضو المُزال): يخرج من غرفة المحادثة فورًا —
  // وكان يبقى مستقبِلًا أحداث الغرفة بعد إزالته. ثم يُبلغ شخصيًا لأنه خرج من الغرفة.
  leaveConvRooms(targetId, Number(req.params.id));
  emitToUser(targetId, "member:removed", { conversationId: Number(req.params.id), userId: targetId });
  io.to("conv:" + req.params.id).emit("member:removed", { conversationId: Number(req.params.id), userId: targetId }); // جولة 2026-12 (RV-ع5): نفس البث يحتاج الهوية للتدوير الحي
  res.json({ ok: true });
});

// ===== Group keys =====
app.post("/api/conversations/:id/group-key/bulk", authRequired, (req, res) => {
  const { entries, key_version } = req.body || {};
  if (!Array.isArray(entries) || !entries.length) return res.status(400).json({ error: "entries required" });
  const version = Number.isInteger(key_version) && key_version > 0 ? key_version : 1;

  const role = stmts.memberRole.get(req.params.id, req.user.id);
  if (!role || !["owner", "admin"].includes(role.role)) return res.status(403).json({ error: "not allowed" });

  const conv = stmts.convById.get(req.params.id);
  if (!conv) return res.status(404).json({ error: "conversation not found" });
  if (version <= conv.current_key_version) {
    return res.status(409).json({ error: "key_version too old", current: conv.current_key_version });
  }

  const memberIds = new Set(stmts.membersOf.all(req.params.id).map((m) => m.id));
  const now = Date.now();

  db.exec("BEGIN");
  let updated = 0;
  const covered = new Set();
  try {
    for (const e of entries) {
      if (!memberIds.has(e.userId)) continue;
      if (typeof e.wrapped_key !== "string" || typeof e.iv !== "string") continue;
      stmts.upsertGroupKey.run(req.params.id, e.userId, req.user.id, e.wrapped_key, e.iv, req.user.public_key, version, now);
      // الجولة البحثية: أول لف ناجح بعد تغيّر العضوية يمحو علم التدوير المضمون
      covered.add(e.userId);
      // درس المراجعة 2026-12-16 (مفاتيح المجموعات): الإصدار append-only — لقطة ملفوف
      // المغلِّف وقت اللف تبقى حية حتى بعد التدويرات اللاحقة (لا upsert يطمسها)
      stmts.insertKeyVersion.run(req.params.id, e.userId, req.user.id, e.wrapped_key, e.iv, req.user.public_key, version, now);
      updated++;
    }
    // A3 (مراجعة 2026-12-18): حارس الترقية الفارغة — لا يتقدم current_key_version
    // ولا يُمسح key_rotation_pending ما لم يُلف مفتاح واحد صالح على الأقل؛ إصدار
    // بلا أي ملفوف لعضو يترك كل الأعضاء على إصدارهم القديم بلا مطابقة، ومسار
    // الإصلاح for-member لا يُفعَّل إذ لا شيء يفرضه. الفشل ذري: الحالة قبل الطلب
    // كما كانت، والعميل يعيد التجميع بجولة for-member.
    if (!updated) { db.exec("ROLLBACK"); return res.status(400).json({ error: "no valid entries" }); }
    stmts.setKeyVersion.run(version, req.params.id);
    // P1 (مراجعة 2026-12-20): العلم لا يُمسح إلا بتغطية كامل الأعضاء الحاليين —
    // كان أول لف صالح يمسحه فيبقى غير المغطى على إصدار قديم بلا إجبار للتدوير
    stmts.setKeyRotationPending.run(covered.size === memberIds.size ? 0 : 1, req.params.id);
    db.exec("COMMIT");
  } catch (e) {
    db.exec("ROLLBACK");
    return res.status(500).json({ error: "transaction failed" });
  }

  const missingMembers = [...memberIds].filter((id) => !covered.has(id));
  io.to("conv:" + req.params.id).emit("group-key:updated", { by: req.user.id, key_version: version });
  // إصلاح L-11: العدّاد يعرض المحدّث فعلًا لا طول القائمة المرسلة
  res.json({ ok: true, updated, key_version: version, complete: missingMembers.length === 0, missingMembers });
});

app.get("/api/conversations/:id/group-key", authRequired, (req, res) => {
  if (!stmts.isMember.get(req.params.id, req.user.id)) return res.status(403).json({ error: "forbidden" });
  const row = stmts.getGroupKey.get(req.params.id, req.user.id);
  const conv = stmts.convById.get(req.params.id);
  res.json({
    ...(row || { wrapped_key: null }),
    current_key_version: conv?.current_key_version || 1,
  });
});

app.get("/api/conversations/:id/key-state", authRequired, (req, res) => {
  if (!stmts.isMember.get(req.params.id, req.user.id)) return res.status(403).json({ error: "forbidden" });
  const conv = stmts.convById.get(req.params.id);
  const mine = db.prepare("SELECT key_version FROM group_keys WHERE conversation_id = ? AND user_id = ?").get(req.params.id, req.user.id);
  res.json({
    current: conv?.current_key_version || 1,
    mine: mine?.key_version || 0,
    up_to_date: (mine?.key_version || 0) === (conv?.current_key_version || 1),
    // الجولة البحثية (MLS/Sender-Keys): تغيّر عضوية منذ آخر تدوير — التدوير مطلوب
    rotation_pending: !!(conv && conv.key_rotation_pending),
  });
});

// المرحلة 3 (تقييم) — علاج حي: لفّ المفتاح الحالي لعضو يفتقده (مشرف/مالك فقط، بلا رفع إصدار)
// غياب المشرف لا يجمّد المحادثة — والتدوير عند تغيّر العضوية مضمون بعلم key_rotation_pending
app.post("/api/conversations/:id/group-key/for-member", authRequired, (req, res) => {
  const { userId, wrapped_key, iv } = req.body || {};
  const role = stmts.memberRole.get(req.params.id, req.user.id);
  if (!role || !["owner", "admin"].includes(role.role)) return res.status(403).json({ error: "not allowed" });
  const conv = stmts.convById.get(req.params.id);
  if (!conv || conv.type === "dm") return res.status(400).json({ error: "bad conversation" });
  if (!Number.isInteger(userId) || !stmts.isMember.get(req.params.id, userId)) return res.status(400).json({ error: "bad member" });
  if (typeof wrapped_key !== "string" || !wrapped_key || typeof iv !== "string" || !iv) return res.status(400).json({ error: "invalid payload" });
  const current = conv.current_key_version || 1;
  const existing = stmts.getGroupKey.get(req.params.id, userId);
  if (existing && existing.key_version === current) return res.status(409).json({ error: "already current" });
  stmts.upsertGroupKey.run(req.params.id, userId, req.user.id, wrapped_key, iv, req.user.public_key, current, Date.now());
  // درس المراجعة 2026-12-16 (مفاتيح المجموعات): العلاج الحي يُسجل أيضًا إصدارًا
  // append-only لصاحبه — لقطة ملفوف المغلِّف وقت اللف تنجو من التدويرات اللاحقة
  stmts.insertKeyVersion.run(req.params.id, userId, req.user.id, wrapped_key, iv, req.user.public_key, current, Date.now());
  // تدقيق التقرير الخارجي (P1): إكمال التغطية يمسح علم التدوير بلا رفع إصدار —
  // نقطة تقارن تمنع سباق الإصدارات حين تبقى التغطية جزئية بعد bulk.
  const covered = db.prepare("SELECT COUNT(DISTINCT g.user_id) AS n FROM group_keys g JOIN conversation_members m ON m.conversation_id = g.conversation_id AND m.user_id = g.user_id WHERE g.conversation_id = ? AND g.key_version = ?").get(req.params.id, current).n;
  const total = stmts.membersOf.all(req.params.id).length;
  if (covered >= total) stmts.setKeyRotationPending.run(0, req.params.id);
  emitToUser(userId, "group-key:updated", { by: req.user.id, key_version: current, conversationId: Number(req.params.id), forYou: true });
  res.json({ ok: true, key_version: current, coverage: covered >= total ? "full" : "partial" });
});

// درس المراجعة 2026-12-16 (مفاتيح المجموعات): جلب الإصدارات الملولفة لي أنا فقط منذ
// آخر إصدار عندي — من غاب عن تدويرين يجلب الملفوفات المحفوظة append-only ويفك ما لُفّ له
// فحسب، فلا يفقد تاريخ النافذة الوسطى. لا ملفوف لغير صاحبه في أي ناتج.
app.get("/api/conversations/:id/group-key/versions", authRequired, (req, res) => {
  if (!stmts.isMember.get(req.params.id, req.user.id)) return res.status(403).json({ error: "forbidden" });
  const conv = stmts.convById.get(req.params.id);
  if (!conv) return res.status(404).json({ error: "not found" });
  const sinceN = Number(req.query.since);
  const since = (Number.isInteger(sinceN) && sinceN >= 0) ? sinceN : 0;
  const rows = stmts.keyVersionsForUser.all(req.params.id, req.user.id, since);
  res.json({
    versions: rows.map((r) => ({
      keyVersion: r.keyVersion, wrapped_key: r.wrapped_key, iv: r.iv,
      owner_public_key: r.owner_public_key,
    })),
    current: conv.current_key_version || 1,
  });
});

// المرحلة 3 (تقييم) — الأدوار: المالك فقط يرقّي/يخفّض، ولا يمس مالكًا
app.patch("/api/conversations/:id/members/:userId/role", authRequired, (req, res) => {
  const role = stmts.memberRole.get(req.params.id, req.user.id);
  if (!role || role.role !== "owner") return res.status(403).json({ error: "owner only" });
  const targetId = Number(req.params.userId);
  const tRole = stmts.memberRole.get(req.params.id, targetId);
  if (!tRole || tRole.role === "owner") return res.status(400).json({ error: "bad target" });
  const newRole = req.body?.role;
  if (!["admin", "member"].includes(newRole)) return res.status(400).json({ error: "bad role" });
  stmts.setMemberRole.run(newRole, req.params.id, targetId);
  io.to("conv:" + req.params.id).emit("member:role", { conversationId: Number(req.params.id), userId: targetId, role: newRole });
  res.json({ ok: true });
});

// المرحلة 3 (تقييم) — مغادرة: نقل ملكية تلقائي، وحذف المحادثة+ملفاتها عند آخر عضو
app.post("/api/conversations/:id/leave", authRequired, (req, res) => {
  const cid = Number(req.params.id);
  if (!Number.isInteger(cid) || cid <= 0) return res.status(400).json({ error: "bad id" });
  const role = stmts.memberRole.get(cid, req.user.id);
  if (!role) return res.status(404).json({ error: "not a member" });
  const conv = stmts.convById.get(cid);
  if (!conv || conv.type === "dm") return res.status(400).json({ error: "cannot leave dm" });
  // P0 (مراجعة 2026-12-20): المغادرة معاملة واحدة — كانت الخطوات متفرقة ففشل منتصفها
  // يترك حالة جزئية، ونقل الملكية كان يحدّث الأدوار دون conversations.owner_id
  db.exec("BEGIN");
  try {
    if (stmts.countMembers.get(cid).c - 1 === 0) {
      // آخر عضو: الملفات تُحذف من القرص بعد الالتزام — CASCADE يمسح صفوفها مع المحادثة
      const ids = stmts.convAttachmentIds.all(cid).map((a) => a.id);
      stmts.deleteConv.run(cid);
      db.exec("COMMIT");
      // المحادثة ميتة — كل المقابس تخرج من غرفتها فورًا (لا أحداث لأجسام محذوفة)
      const deadSids = io.sockets.adapter.rooms.get("conv:" + cid);
      if (deadSids) for (const sid of deadSids) { const s = io.sockets.sockets.get(sid); if (s) s.leave("conv:" + cid); }
      for (const id of ids) fs.promises.unlink(path.join(UPLOAD_DIR, id + ".bin")).catch(() => {});
      return res.json({ ok: true, deleted: true });
    }
    if (role.role === "owner") {
      const heir = stmts.firstAdminOrMember.get(cid, req.user.id);
      if (heir) {
        stmts.setMemberRole.run("owner", cid, heir.user_id);
        stmts.updateConvOwner.run(heir.user_id, cid);
      } else {
        stmts.updateConvOwner.run(null, cid);
      }
    }
    stmts.removeMember.run(cid, req.user.id);
    stmts.deleteGroupKeyForUser.run(cid, req.user.id);
    stmts.deleteKeyVersionsForUser.run(cid, req.user.id); // تقليل الاحتفاظ
    // الجولة البحثية (MLS/Sender-Keys): المغادر يعرف المفتاح الحالي — التدوير مضمون عند الفتح
    stmts.setKeyRotationPending.run(1, cid);
    db.exec("COMMIT");
  } catch (e) {
    db.exec("ROLLBACK");
    return res.status(500).json({ error: "leave failed" });
  }
  // درس المراجعة 2026-12-16: المغادر يخرج من الغرفة فورًا قبل البث لبقية الأعضاء
  leaveConvRooms(req.user.id, cid);
  emitToUser(req.user.id, "member:removed", { conversationId: cid, userId: req.user.id });
  io.to("conv:" + cid).emit("member:removed", { conversationId: cid, userId: req.user.id });
  res.json({ ok: true });
});

// المرحلة 3-ت3 (تقييم): بث لحظي عند تبديل هوية E2EE — المحادثات المشتركة فقط
setOnPublicKeyChanged((userId) => {
  try {
    const convs = db.prepare("SELECT conversation_id FROM conversation_members WHERE user_id = ?").all(userId);
    for (const c of convs) io.to("conv:" + c.conversation_id).emit("peer-key:changed", { userId });
  } catch (e) { console.error("[peer-key]", e.message); }
});

// مراجعة 2026-12 (v4-ع1): إبطال الجلسة/الجهاز/الإصدار يفصل مقابس WebSocket الحية فورًا —
// كان التحقق عند المصافحة حصرًا، فمقبس مُسرَق كان يبقى في غرف user:/conv: يستقبل ويرسل
// بعد «تسجيل الخروج» ما دام العميل يرد على ping. jti = الجلسة، deviceId = الجهاز،
// بلا خيارَيْن = كل مقابس المستخدم (تغيير كلمة المرور/رفع الإصدار/حذف الحساب).
setOnSessionsRevoked((userId, { jti, deviceId } = {}) => {
  try {
    // P1 (مراجعة 2026-12-20): توجيه عبر غرفة user:<id> بدل مسح كل مقابس النظام في كل إبطال
    const sids = io.sockets.adapter.rooms.get("user:" + userId);
    if (!sids) return;
    for (const sid of [...sids]) {
      const s = io.sockets.sockets.get(sid);
      if (!s) continue;
      if (jti && s.data.jti !== jti) continue;
      if (deviceId && s.data.deviceId !== deviceId) continue;
      s.disconnect(true);
    }
  } catch (e) { console.error("[ws-revoke]", e.message); }
});

// ===== F4-ت15: النسخ الاحتياطي المشفر (تصدير/استيراد بيانات المستخدم) =====
// الخادم يرجع سجل المستخدم (نصوص معتمة E2EE كما هي)؛ العميل يشفر الملف بعبارة
// PBKDF2-SHA256 600k + AES-GCM قبل حفظه — لا يرى الخادم العبارة ولا الملف المشفر.
// الاستيراد أرشيفي: محادثات جديدة يملكها المستورد، الرسائل بنصوصها المعتمة وسلاسلها الزمنية المضببة.
app.get("/api/backup/export", authRequired, (req, res) => {
  const convs = stmts.convList.all(req.user.id, req.user.id, req.user.id, req.user.id, req.user.id);
  const out = [];
  // v4-ع4: سقف إجمالي على التصدير — 50×5000 بلا سقف كان يجلب 250k صفًا متزامنًا
  // ويبنيها في الذاكرة (جليد حلقة أحداث/نفاد ذاكرة بتكرار النداء). مطابق لسقف الاستيراد.
  const EXPORT_TOTAL_CAP = 5000;
  // KWAEN-4 (BK-006): سقف العدّ رسائل لا بايتات — كل رسالة حتى WIRE_CIPHER_MAX=600KB
  // كان يعني استجابة حتى ~3GB تُبنى كسلسلة واحدة في الذاكرة (OOM بتكرار النداء).
  const EXPORT_BYTE_CAP = 24 * 1024 * 1024;
  // تدقيق التقرير الخارجي (P1): النسخة الاحتياطية كانت تحفظ رسالة المرفق بلا الملف
  // نفسه — استعادة غير مكتملة لأي محادثة بمرفقات. الملفات المشفرة طرف-لطرف تُنسخ
  // معتمة كما هي (الخادم لا يفكها أبدًا — ADR-009) بسقف إجمالي قابل للضبط، وما
  // يتجاوز السقف يُدرج في attachments_skipped بشفافية كاملة.
  const BACKUP_ATTACH_CAP_BYTES = Math.max(0, Number(process.env.BACKUP_ATTACH_CAP_MB || 3)) * 1024 * 1024;
  let exported = 0;
  let approxBytes = 0;
  let truncated = false;
  let attachBytes = 0;
  let skippedTotal = 0;
  for (const c of convs.slice(0, 50)) {
    if (exported >= EXPORT_TOTAL_CAP || truncated) break;
    const hist = getHistory(c.id, Math.min(5000, EXPORT_TOTAL_CAP - exported), null);
    const msgs = hist.messages.map((m) => ({
      type: m.type, ciphertext: m.ciphertext, iv: m.iv, time: m.time, key_version: m.key_version,
      attachment_id: m.attachmentId || null, // تدقيق التقرير الخارجي (P1): ربط الرسالة بمرفقها في النسخة
    }));
    const convBytes = msgs.reduce((n, m) => n + String(m.ciphertext || "").length + String(m.iv || "").length + 64, 0);
    if (approxBytes > 0 && approxBytes + convBytes > EXPORT_BYTE_CAP) { truncated = true; break; }
    approxBytes += convBytes;
    exported += msgs.length;
    const attachments = [];
    const skipped = [];
    const seen = new Set();
    for (const m of hist.messages) {
      const aid = m.attachmentId;
      if (aid && ATTACH_ID_RE.test(String(aid)) && !seen.has(aid)) {
        seen.add(aid);
        const row = stmts.getAttachment.get(aid);
        if (!row || row.conversation_id !== c.id) continue;
        const fPath = path.join(UPLOAD_DIR, aid + ".bin");
        let buf = null;
        try { buf = fs.readFileSync(fPath); } catch { buf = null; }
        if (!buf || buf.byteLength !== row.size_bytes) { skipped.push(aid); continue; }
        if (attachBytes + buf.byteLength > BACKUP_ATTACH_CAP_BYTES) { skipped.push(aid); continue; }
        attachBytes += buf.byteLength;
        attachments.push({ id: aid, size: buf.byteLength, data: buf.toString("base64") });
      }
    }
    skippedTotal += skipped.length;
    out.push({
      type: c.type, name: c.name, keyVersion: c.keyVersion,
      messages: msgs,
      attachments,
      ...(skipped.length ? { attachments_skipped: skipped } : {}),
    });
  }
  res.json({
    v: 1, exportedAt: Date.now(), truncated,
    attachments_total_bytes: attachBytes,
    ...(skippedTotal ? { attachments_skipped_total: skippedTotal } : {}),
    user: { username: req.user.username, public_key: req.user.public_key, address: req.user.address },
    conversations: out,
  });
});

app.post("/api/backup/import", authRequired, aw(async (req, res) => {
  const { conversations } = req.body || {};
  if (!Array.isArray(conversations) || !conversations.length) return res.status(400).json({ error: "conversations required" });
  if (conversations.length > 50) return res.status(400).json({ error: "too many conversations (max 50)" });
  let total = 0;
  for (const c of conversations) total += Array.isArray(c && c.messages) ? c.messages.length : 0;
  if (total > 5000) return res.status(400).json({ error: "too many messages (max 5000)" });

  // تدقيق التقرير الخارجي (P1): استعادة المرفقات — ملفات مشفرة طرف-لطرف تُعيد
  // إنشاء صفوفها وملفاتها بمعرفات جديدة مع إعادة ربط الرسائل، داخل المعاملة نفسها؛
  // فشل كتابة أي ملف = تراجع ذري (الصفوف)، وملفات مكتوبة قبل الفشل تكنسها مهلة
  // المرفقات اليتيمة القائمة (ORPHAN_GRACE_MS).
  const BACKUP_ATTACH_CAP_BYTES = Math.max(0, Number(process.env.BACKUP_ATTACH_CAP_MB || 3)) * 1024 * 1024;
  const created = [];
  db.exec("BEGIN");
  try {
    for (const c of conversations.slice(0, 50)) {
      const type = ["dm", "group", "channel"].includes(c && c.type) ? c.type : "group";
      const name = typeof (c && c.name) === "string" ? c.name.slice(0, 80) : null;
      const info = stmts.insertConv.run(type, name, req.user.id, Date.now());
      const cid = info.lastInsertRowid;
      stmts.addMember.run(cid, req.user.id, "owner", Date.now());
      // استعادة مرفقات هذه المحادثة (اختياري — النسخ القديمة بلا attachments سليمة)
      const idMap = new Map(); // معرف النسخة → المعرف الجديد
      let attBytes = 0;
      const atts = Array.isArray(c.attachments) ? c.attachments.slice(0, 500) : [];
      for (const a of atts) {
        const aid = a && typeof a.id === "string" ? a.id : "";
        if (!ATTACH_ID_RE.test(aid)) continue;
        if (!Number.isInteger(a.size) || a.size <= 0 || a.size > MAX_FILE_SIZE) continue;
        if (typeof a.data !== "string" || !a.data) continue;
        let buf = null;
        try { buf = Buffer.from(a.data, "base64"); } catch { buf = null; }
        if (!buf || buf.byteLength !== a.size) continue;
        if (attBytes + buf.byteLength > BACKUP_ATTACH_CAP_BYTES) continue;
        const used = stmts.userUsage.get(req.user.id).used;
        if (used + buf.byteLength > STORAGE_QUOTA_BYTES) continue;
        const newId = db.prepare("SELECT 1 FROM attachments WHERE id = ?").get(aid)
          ? crypto.randomBytes(16).toString("hex") : aid; // تصادم نظري → معرف جديد وإعادة ربط
        // KWAEN-6 (CodeQL http-to-file-access #37): حصن مضاعف — اسم الملف يُبنى حصرًا من
        // معرف مطابق للنمط السداسي الصارم (aid مفحوص أعلاه أو hex عشوائي)، والتحقق الصريح
        // هنا يجعل الثابت قابلًا للفحص الآلي ويغلق أي انحراف مستقبلي في مصدر المعرف
        if (!ATTACH_ID_RE.test(newId)) continue;
        stmts.insertAttachment.run(newId, cid, req.user.id, buf.byteLength, Date.now());
        await fs.promises.writeFile(path.join(UPLOAD_DIR, newId + ".bin"), buf);
        attBytes += buf.byteLength;
        idMap.set(aid, newId);
      }
      const msgs = Array.isArray(c.messages) ? c.messages : [];
      let n = 0;
      for (const m of msgs) {
        if (!m || typeof m.ciphertext !== "string" || !m.ciphertext || typeof m.iv !== "string" || !m.iv) continue;
        const time = Number.isInteger(m.time) && m.time > 0 ? m.time : Date.now();
        const mtype = ["text", "file", "voice"].includes(m.type) ? m.type : "text";
        const mAtt = typeof m.attachment_id === "string" && ATTACH_ID_RE.test(m.attachment_id)
          ? (idMap.get(m.attachment_id) || null) : null;
        stmts.insertMessage.run(cid, req.user.id, mtype, m.ciphertext.slice(0, 100000), m.iv.slice(0, 1000), 0, time, Number.isInteger(m.key_version) ? m.key_version : 1, mAtt, null);
        n++;
      }
      created.push({ id: cid, type, name, messages: n, attachments: idMap.size });
    }
    db.exec("COMMIT");
  } catch (e) {
    db.exec("ROLLBACK");
    return res.status(500).json({ error: "import failed" });
  }
  res.json({ ok: true, created: created.length, conversations: created });
}));

// ===== G-1: الحفظ السحابي المشفر عبر جوجل — نسخة واحدة معتمة لكل مستخدم =====
// العميل يشفر سجله ومفاتيحه بعبارة (PBKDF2 + AES-GCM) ثم يرفع الملف؛ الخادم
// يخزنه معتمًا ولا يفكه أبدًا (نفس نمط key-backup F4-ت15). الرفع/الاستعادة
// لمربوطي جوجل فقط — وظيفة الدخول عبر جوجل: «لمن يريد أن يحفظ دردشته أو مراسلاته».
const CLOUD_BACKUP_MAX = 6 * 1024 * 1024;
// تدقيق التقرير الخارجي (P2): سقف أعلى لدورات PBKDF2 — كان الحد الأدنى فقط،
// ونسخة سحابية بقيمة دورات مرتفعة جدًا تجعل الاستعادة غير عملية على جهاز صاحبها.
// النطاق: 100k (الحد الأدنى القائم) ← 5M (سخي للاستخدام المشروع، يمنع القيم الشاذة).
const CLOUD_PBKDF2_MAX_ITERATIONS = 5_000_000;
function validCloudBlob(b) {
  if (!b || typeof b !== "object") return false;
  if (b.format !== "yijeeb-backup" || (b.v !== 1 && b.v !== 2)) return false;
  const fields = ["salt", "iv", "ciphertext"];
  if (!fields.every((k) => typeof b[k] === "string" && b[k].length > 0)) return false;
  if (!Number.isInteger(b.iterations) || b.iterations < 100000 || b.iterations > CLOUD_PBKDF2_MAX_ITERATIONS) return false;
  // تحقق أطوال العناصر المشفرة فعليًا (قبل base64): ملح 8←64 بايت، IV-GCM = 12 بايت حصرًا
  try {
    const saltLen = Buffer.from(b.salt, "base64").length;
    const ivLen = Buffer.from(b.iv, "base64").length;
    if (saltLen < 8 || saltLen > 64 || ivLen !== 12) return false;
  } catch { return false; }
  return true;
}
app.post("/api/backup/cloud", authRequired, (req, res) => {
  if (!req.user.google_sub) return res.status(403).json({ error: "cloud_backup_requires_google" });
  const blob = req.body;
  if (!validCloudBlob(blob)) return res.status(400).json({ error: "invalid backup blob" });
  const size = Buffer.byteLength(JSON.stringify(blob), "utf8");
  if (size > CLOUD_BACKUP_MAX) return res.status(413).json({ error: "backup too large" });
  const now = Date.now();
  const prev = stmts.getCloudBackup.get(req.user.id);
  stmts.upsertCloudBackup.run(req.user.id, JSON.stringify(blob), size, prev ? prev.created_at : now, now);
  metrics.inc("cloud_backup_saves");
  res.json({ ok: true, size, updated_at: now });
});
app.get("/api/backup/cloud", authRequired, (req, res) => {
  const row = stmts.getCloudBackup.get(req.user.id);
  if (!row) return res.status(404).json({ error: "no cloud backup" });
  res.json({ blob: JSON.parse(row.blob), size_bytes: row.size_bytes, created_at: row.created_at, updated_at: row.updated_at });
});
app.delete("/api/backup/cloud", authRequired, (req, res) => {
  const r = stmts.deleteCloudBackup.run(req.user.id);
  res.json({ ok: true, deleted: r.changes > 0 });
});

// ===== Stories =====
app.post("/api/stories", authRequired, (req, res) => {
  const { ciphertext, iv, type, wrapped } = req.body || {};
  if (!ciphertext || !iv) return res.status(400).json({ error: "missing" });
  // إصلاح N-07 (مراجعة v2.0): قائمة بيضاء لأنواع القصص
  const storyType = ["text", "image", "voice"].includes(type) ? type : "text";
  // H-04 الجذري: قصة بلا مفاتيح مغلّفة = غير قابلة للقراءة لأي أحد — تُرفض
  if (!Array.isArray(wrapped) || !wrapped.length) {
    return res.status(400).json({ error: "wrapped keys required (author + audience)" });
  }
  // الجمهور المسموح: المؤلف + من يشاركه محادثة — لا مفتاح لخارج الدائرة
  const viewers = new Set([req.user.id, ...stmts.storyViewers.all(req.user.id).map((r) => r.uid)]);
  const keys = [];
  for (const w of wrapped.slice(0, 50)) {
    const uid = Number(w && w.userId);
    if (!Number.isInteger(uid) || !viewers.has(uid)) continue;
    if (typeof w.wrapped_key !== "string" || !w.wrapped_key || w.wrapped_key.length > 600) continue;
    if (typeof w.iv !== "string" || !w.iv || w.iv.length > 100) continue;
    keys.push({ userId: uid, wrapped_key: w.wrapped_key, iv: w.iv });
  }
  if (!keys.length) return res.status(400).json({ error: "no valid wrapped keys in audience" });

  const now = Date.now();
  const info = stmts.insertStory.run(req.user.id, ciphertext, iv, storyType, now, now + 24 * 3600 * 1000);
  const sid = info.lastInsertRowid;
  for (const k of keys) stmts.insertStoryKey.run(sid, k.userId, k.wrapped_key, k.iv);
  res.json({ id: sid, audience: keys.length });
});

// ===== PDPL: حذف الحساب (إخفاء هوية) — DELETE /api/account =====
// يتطلب كلمة المرور للحسابات كلمة-المرور؛ حسابات جوجل تمر بالتوكن الحي وحده.
// الحصيلة: صف المستخدم محيّر (بلا اسم/بريد/مفتاح/هُويّة رابطة)، token_version يقفز
// فيقتل كل الجلسات فورًا، والأجهزة والمفاتيح والنسخ والقصص ورموز التوجيه والعضويات
// تُمحى له حصرًا. رسائله المعتمة تبقى (sender_id RESTRICT بالتصميم) بلا ربط هُويّة.
app.delete("/api/account", authRequired, aw(async (req, res) => {
  const body = req.body || {};
  const u = stmts.findUserCredentialsById.get(req.user.id);
  if (!u) return res.status(404).json({ error: "user not found" });
  // KWAEN-4 (BK-003): كان googleOnly = !!u.google_sub — أي حساب سُجّل بكلمة مرور ثم
  // رُبط بجوجل بالبريد الموثق كان يقفز فوق تأكيد كلمة المرور. الربط الآن:
  // التأكيد بكلمة المرور لكل حساب بهاش فعلي ($2…)، أو إعادة إثبات هوية جوجل طازجة.
  // حسابات جوجل الصرفة (بلا كلمة مرور محلية «») تبقى دون تأكيد إضافي.
  const realHash = typeof u.password_hash === "string" && u.password_hash.startsWith("$2");
  let confirmed = false;
  if (realHash) {
    if (typeof body.password === "string" && body.password) {
      try { confirmed = await bcrypt.compare(body.password, u.password_hash); } catch { confirmed = false; }
      if (!confirmed) return res.status(403).json({ error: "wrong credentials" });
    } else if (u.google_sub && typeof body.google_id_token === "string" && body.google_id_token) {
      try {
        const gp = await verifyGoogleIdToken(body.google_id_token);
        confirmed = !!(gp && gp.sub === u.google_sub); // رمز ID طازج ≤10 دقائق موقّع من جوجل
      } catch { confirmed = false; }
      if (!confirmed) return res.status(403).json({ error: "invalid google credential" });
    } else {
      return res.status(400).json({ error: "password confirmation required" });
    }
  }
  const anon = "deleted_" + crypto.randomBytes(8).toString("hex");
  // P0: hashSync كان يجمد حلقة الأحداث عند حذف كل حساب — hash غير متزامن
  const deadHash = await bcrypt.hash(crypto.randomBytes(24).toString("base64"), 10);
  db.exec("BEGIN");
  let orphanAttachmentIds = [];
  try {
    stmts.markRotationPendingForUserConvs.run(u.id); // KWAEN-4 (DB-003) قبل محو العضويات
    stmts.anonymizeUser.run(anon, deadHash, u.id);
    stmts.deleteSessionsForUser.run(u.id);
    stmts.deleteRefreshTokensForUser.run(u.id); // YJ-11: عائلات التحديث تُمحى في معاملة الحذف نفسها
    stmts.deleteDevicesForUser.run(u.id);
    stmts.deleteDeviceTokensForUser.run(u.id);
    stmts.deletePrekeysForUser.run(u.id);
    stmts.deleteAllPrekeyWrapsForUser.run(u.id);
    stmts.deleteDeviceKeyWrapsForUser.run(u.id);
    stmts.deleteKeyBackup.run(u.id);
    stmts.deleteCloudBackupsForUser.run(u.id);
    stmts.deleteStoriesForUser.run(u.id); // story_keys/story_views تتبع بCASCADE
    stmts.deleteRoutingTokensForUser.run(u.id);
    stmts.deleteGroupKeysForUser.run(u.id);
    stmts.deleteGroupKeyVersionsForUser.run(u.id);
    stmts.deleteRoomJoinRequestsForUser.run(u.id);
    stmts.deleteRoomLinksForUser.run(u.id);
    stmts.deleteDeviceEventsForUser.run(u.id); // KWAEN-4 (BK-002/DB-001): أحداث الأجهزة كانت تنجو
    stmts.deleteTotpRecoveryForUser.run(u.id); // KWAEN-4 (BK-002/DB-002): هاشات رموز الاسترداد
    stmts.deleteStoryKeysForUser.run(u.id); // KWAEN-4 (BK-002): مفاتيح قصص الآخرين التي يحملها
    stmts.deleteMembershipsForUser.run(u.id);
    // KWAEN-4 (BK-001/DB-004): المحادثات التي لم يعد لها أي عضو تُحذف كاملة (رسائلها
    // ومرفقاتها صفوفًا) وملفاتها تُجمع للفك بعد الالتزام — بلا await داخل المعاملة
    for (const oc of stmts.listOrphanConversationIds.all()) {
      orphanAttachmentIds.push(...stmts.listConversationAttachmentIds.all(oc.id).map((r) => r.id));
      stmts.deleteConversationChildren.run(oc.id);
      stmts.deleteConversationJoinRequests.run(oc.id);
      stmts.deleteConversationRoutingTokens.run(oc.id);
      stmts.deleteConversationGroupKeys.run(oc.id);
      stmts.deleteConversationGroupKeyVersions.run(oc.id);
      stmts.deleteConversationMessages.run(oc.id);
      stmts.deleteConversationAttachments.run(oc.id);
      stmts.deleteConversationRow.run(oc.id);
    }
    // DB-014 (W5.2): نية محو بيانات الوكلاء داخل المعاملة نفسها — إما تُلتزم مع الحذف أو لا يُحذف الحساب (نمط Outbox)
    agentPurgeQueue.enqueue(u.id);
    db.exec("COMMIT");
  } catch (e) {
    db.exec("ROLLBACK");
    return res.status(500).json({ error: "account deletion failed" });
  }
  // فك ملفات المرفقات اليتيمة بعد الالتزام (نمط leave — فشل القرص لا يعيد الحذف)
  for (const id of orphanAttachmentIds) {
    fs.promises.unlink(path.join(UPLOAD_DIR, id + ".bin")).catch(() => {});
  }
  // DB-014 (W5.2): صرف فوري للطابور بعد الالتزام — أي فشل يبقى محفوظًا
  // لإعادة المحاولة الدورية ومرئيًا في /health/deep (pending_agent_purges)
  agentPurgeQueue.drain();
  metrics.inc("account_deleted");
  sessionsRevoked(u.id); // v4-ع1: لا مقبس حي بعد حذف الحساب
  res.status(204).end();
}));

app.get("/api/stories", authRequired, (req, res) => {
  // H-04 الجذري: لا قصة بلا مفتاح مغلق لصاحب الطلب — والمفتاح نفسه فقط لصاحبه
  res.json({ stories: stmts.listStories.all(req.user.id, Date.now()) });
});

// ===== Push (Web Push / VAPID) =====
app.get("/api/push/vapid-public", (_req, res) => {
  const k = push.vapidPublicKey();
  if (!k) return res.status(503).json({ error: "push disabled" });
  res.json({ publicKey: k });
});

app.post("/api/push/subscribe", authRequired, (req, res) => {
  const { subscription } = req.body || {};
  if (!subscription || typeof subscription.endpoint !== "string") {
    return res.status(400).json({ error: "invalid subscription" });
  }
  // حد حجم الاشتراك — منع تخزين سلسلة JSON ضخمة في القاعدة
  if (JSON.stringify(subscription).length > 8000) return res.status(400).json({ error: "subscription too large" });
  // درس التحقق المستقل: فشل التسجيل (حجم/وجهة SSRF) = 400 صريح — كان يُتجاهل بصمت
  if (!push.registerSubscription(req.user.id, subscription)) return res.status(400).json({ error: "invalid subscription" });
  res.json({ ok: true });
});

app.post("/api/push/unsubscribe", authRequired, (req, res) => {
  const { subscription } = req.body || {};
  // إصلاح: الإلغاء مقيد بمالك الاشتراك — كان أي مستخدم يملك JSON الاشتراك
  // يستطيع حذف اشتراك دفع مستخدم آخر
  if (subscription) push.unregisterSubscription(subscription, req.user.id);
  res.json({ ok: true });
});

// ===== F5-ت19: الغرف الدائمة برابط =====
// قرار موثق (docs/design-f5-f6.md): الرابط دائم بلا انتهاء زمني، والمضيف
// يجدّده فيميت القديم فورًا، والانضمام عبر قائمة انتظار يعتمدها المضيف
// يدويًا — لا انضمام صامت عبر الرابط إطلاقًا.
function roomHostRole(convId, userId) {
  const role = stmts.memberRole.get(convId, userId);
  return role && ["owner", "admin"].includes(role.role) ? role.role : null;
}
const ROOM_TOKEN_RE = /^[a-f0-9]{32}$/;

// إنشاء غرفة دائمة (مجموعة برابط مشاركة) — المالك يصبح المضيف
app.post("/api/rooms", authRequired, (req, res) => {
  const { name, members } = req.body || {};
  const roomName = typeof name === "string" ? name.trim().slice(0, 80) : "";
  if (!roomName) return res.status(400).json({ error: "name required" });
  const memberList = Array.isArray(members)
    ? members.filter((u) => typeof u === "string" && u).slice(0, 50)
    : [];
  const info = stmts.insertConv.run("group", roomName, req.user.id, Date.now());
  const cid = info.lastInsertRowid;
  stmts.addMember.run(cid, req.user.id, "owner", Date.now());
  for (const entry of memberList) {
    const u = findMember(entry);
    if (u) stmts.addMember.run(cid, u.id, "member", Date.now());
  }
  const token = crypto.randomBytes(16).toString("hex");
  try { stmts.insertRoomLink.run(cid, token, req.user.id, Date.now()); }
  catch { return res.status(500).json({ error: "room link failed" }); }
  res.json({ id: cid, token });
});

// قراءة الرابط الحالي — للمضيف/المدير فقط
app.get("/api/rooms/:id/link", authRequired, (req, res) => {
  if (!roomHostRole(req.params.id, req.user.id)) return res.status(403).json({ error: "not allowed" });
  const link = stmts.getRoomLinkByConv.get(req.params.id);
  if (!link) return res.status(404).json({ error: "no room link" });
  res.json({ token: link.token, created_at: link.created_at, rotated_at: link.rotated_at });
});

// ضمان وجود رابط — يُنشئه للمجموعات القديمة التي أُنشئت قبل ت19، ويعيد الموجود كما هو
app.post("/api/rooms/:id/link", authRequired, (req, res) => {
  if (!roomHostRole(req.params.id, req.user.id)) return res.status(403).json({ error: "not allowed" });
  const conv = stmts.convById.get(req.params.id);
  if (!conv || conv.type === "dm") return res.status(400).json({ error: "bad room" });
  const existing = stmts.getRoomLinkByConv.get(req.params.id);
  if (existing) return res.json({ token: existing.token, existed: true });
  const token = crypto.randomBytes(16).toString("hex");
  try { stmts.insertRoomLink.run(req.params.id, token, req.user.id, Date.now()); }
  catch { return res.status(500).json({ error: "room link failed" }); }
  res.json({ token, existed: false });
});

// تجديد الرابط — القديم يموت فورًا (سياسة الإبطال الفوري الموثقة)
app.post("/api/rooms/:id/link/rotate", authRequired, (req, res) => {
  if (!roomHostRole(req.params.id, req.user.id)) return res.status(403).json({ error: "not allowed" });
  const link = stmts.getRoomLinkByConv.get(req.params.id);
  if (!link) return res.status(404).json({ error: "no room link" });
  const token = crypto.randomBytes(16).toString("hex");
  stmts.rotateRoomLink.run(token, Date.now(), req.params.id);
  res.json({ token });
});

// الانضمام عبر رابط غرفة — ينشئ طلبًا في قائمة انتظار المضيف (لا انضمام صامت)
app.post("/api/rooms/join/:token", authRequired, (req, res) => {
  const tk = String(req.params.token || "");
  if (!ROOM_TOKEN_RE.test(tk)) return res.status(404).json({ error: "not found" });
  const link = stmts.getRoomLinkByToken.get(tk);
  if (!link) return res.status(404).json({ error: "not found" });
  if (stmts.isMember.get(link.conversation_id, req.user.id)) {
    return res.json({ status: "member", conversationId: link.conversation_id });
  }
  // سقف الطلبات المعلقة — منع الإغراق
  if (stmts.countPendingJoinRequests.get(link.conversation_id).c >= 100) {
    return res.status(409).json({ error: "queue full" });
  }
  // طلب مرفوض سابقًا يُعاد تقديمه (المضيف ربما رفض بالخطأ) — طلب معلق يبقى كما هو
  stmts.insertJoinRequest.run(link.conversation_id, req.user.id, Date.now());
  // المضيفون المتصلون يرون الطلب فورًا
  io.to("conv:" + link.conversation_id).emit("room:requests", { conversationId: link.conversation_id });
  res.json({ status: "pending", conversationId: link.conversation_id });
});

// قائمة الطلبات المعلقة — للمضيف/المدير فقط
app.get("/api/rooms/:id/requests", authRequired, (req, res) => {
  if (!roomHostRole(req.params.id, req.user.id)) return res.status(403).json({ error: "not allowed" });
  res.json({ requests: stmts.pendingJoinRequests.all(req.params.id) });
});

// قرار المضيف على طلب انضمام — الموافقة تضيف العضو وتنشئ رمز توجيهه وتخبره فورًا
app.post("/api/rooms/:id/requests/:reqId", authRequired, (req, res) => {
  if (!roomHostRole(req.params.id, req.user.id)) return res.status(403).json({ error: "not allowed" });
  const decision = (req.body || {}).decision;
  if (!["approve", "reject"].includes(decision)) return res.status(400).json({ error: "bad decision" });
  const reqId = Number(req.params.reqId);
  if (!Number.isInteger(reqId)) return res.status(400).json({ error: "bad request id" });
  const row = stmts.getJoinRequest.get(reqId, req.params.id);
  if (!row) return res.status(404).json({ error: "request not found" });
  if (row.status !== "pending") return res.status(409).json({ error: "already decided" });
  if (decision === "approve") {
    const target = stmts.findUserById.get(row.user_id);
    if (!target) return res.status(404).json({ error: "user not found" });
    // KWAEN-4 (BK-011): سباق عضوية قائمة كان ينفجر PK في 500 — رفض صريح بـ409
    if (stmts.isMember.get(req.params.id, row.user_id)) return res.status(409).json({ error: "already a member" });
    // KWAEN-4 (DB-005/DB-006): ذرية الإضافة + علم التدوير (نمط removeMember)
    db.exec("BEGIN");
    try {
      stmts.addMember.run(req.params.id, row.user_id, "member", Date.now());
      stmts.setKeyRotationPending.run(1, req.params.id);
      db.exec("COMMIT");
    } catch (e) {
      db.exec("ROLLBACK");
      return res.status(500).json({ error: "approval failed" });
    }
    try { ensureRoutingToken(req.params.id, row.user_id); } catch { /* يُنشأ عند أول قائمة محادثات */ }
    io.to("conv:" + req.params.id).emit("member:added", { conversationId: Number(req.params.id), userId: target.id, username: target.username }); // جولة 2026-12 (RV-ع5): conversationId في بث الغرفة — كان علاج المفتاح الحي عند المشرفين ميتًا بلا هويته
    emitToUser(target.id, "member:added", { conversationId: Number(req.params.id), userId: target.id, username: target.username });
    emitToUser(row.user_id, "room:joined", { conversationId: Number(req.params.id) });
  }
  stmts.setJoinRequestStatus.run(decision === "approve" ? "approved" : "rejected", Date.now(), row.id);
  io.to("conv:" + req.params.id).emit("room:requests", { conversationId: Number(req.params.id) });
  res.json({ ok: true });
});

// ===== X3DH prekeys (ADR-006) — مفاتيح مسبقة موقعة لإقامة جلسات DM =====
// الخادم: تخزين الأغلفة والتحقق البنيوي والتوقيعي فقط — لا يفك أي خصوصية أبدًا.
const KID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const PREKEY_MAX_OPKS_PER_UPLOAD = 60;   // سقف الدفعة للطلب الواحد
const PREKEY_MAX_UNUSED_STORED = 80;     // سقف الذخيرة المخزنة غير المستهلكة
const PREKEY_SPK_RETENTION_MS = 7 * 86400000; // SPK المقاعدة تبقى 7 أيام للجلب المتأخر
function validPrekeyEntry(e) {
  return e && typeof e.kid === "string" && KID_RE.test(e.kid)
    && typeof e.spki === "string" && e.spki.length < 200
    && Buffer.from(e.spki, "base64").length === 65
    && isValidP256PublicKey(e.spki);
}
app.post("/api/prekeys", authRequired, (req, res) => {
  const body = req.body || {};
  const spk = body.spk;
  const opks = Array.isArray(body.opks) ? body.opks : [];
  const wraps = Array.isArray(body.wraps) ? body.wraps : [];
  if (opks.length > PREKEY_MAX_OPKS_PER_UPLOAD) return res.status(400).json({ error: "too many opks" });
  if (wraps.length > PREKEY_MAX_OPKS_PER_UPLOAD * 8) return res.status(400).json({ error: "too many wraps" });
  // YJ-15 (CodeQL user-controlled-bypass): أول تسجيل bundle للحساب يتطلب SPK موقعة —
  // لا يُقبل حساب بلا SPK أبدًا (البادئ في X3DH يحتاجها دائمًا، ولم يعد بديلًا أن
  // يُبنى bundle بلا توقيع بحذف الحقل). الفحص مبكرًا قبل تسجيل أي حالة؛ تحديثات
  // OPK اللاحقة تبقى بلا SPK تصميمًا، وأي SPK وارد تبقى موقعة إلزاميًا كما هي
  if (!spk && !stmts.currentSpk.get(req.user.id)) {
    return res.status(400).json({ error: "signed spk required" });
  }
  // مفتاح التوقيع: أول رفع يسجله ويثبت بعدها — أي محاولة استبدال لاحقة تُرفض (تدويره مسموّك بجولة منفصلة)
  const cur = stmts.getSigningPubkey.get(req.user.id);
  const sgpk = typeof body.signing_pubkey === "string" && body.signing_pubkey.length < 200 ? body.signing_pubkey : null;
  if (cur && cur.signing_pubkey && sgpk && sgpk !== cur.signing_pubkey) {
    return res.status(400).json({ error: "signing key mismatch" });
  }
  let signPk = cur && cur.signing_pubkey ? cur.signing_pubkey : null;
  if (!signPk) {
    if (!sgpk || !isValidP256PublicKey(sgpk)) return res.status(400).json({ error: "signing_pubkey required" });
    if (!stmts.setSigningPubkey.run(sgpk, req.user.id).changes) {
      // سباق تسجيل متزامن: من سجل قبلنا يفوز — يجب أن يطابق وإلا رفض
      const again = stmts.getSigningPubkey.get(req.user.id);
      if (!again || !again.signing_pubkey || again.signing_pubkey !== sgpk) return res.status(400).json({ error: "signing key mismatch" });
    }
    signPk = sgpk;
  }
  // SPK: توقيع إلزامي على bytes المفتاح الخام بمفتاح توقيع الحساب
  let spkKid = null;
  if (spk) {
    if (!validPrekeyEntry(spk) || typeof spk.sig !== "string" || !spk.sig.length || spk.sig.length > 200) {
      return res.status(400).json({ error: "bad spk" });
    }
    const msg = Buffer.from(spk.spki, "base64");
    if (!verifyEcdsaP256Raw(signPk, spk.sig, msg)) return res.status(400).json({ error: "bad spk signature" });
    stmts.insertPrekey.run(req.user.id, spk.kid, "spk", spk.spki, spk.sig, Date.now());
    stmts.retireOtherSpks.run(Date.now(), req.user.id, spk.kid);
    stmts.pruneRetiredSpks.run(req.user.id, Date.now() - PREKEY_SPK_RETENTION_MS);
    spkKid = spk.kid;
  }
  // OPKs: بلا توقيع (مفتاح مرة واحدة) — بنيوي سليم فقط، والسقف يُقص أقدم المستهلكة/الزائدة
  for (const o of opks) {
    if (!validPrekeyEntry(o)) return res.status(400).json({ error: "bad opk" });
  }
  const now = Date.now();
  for (const o of opks) stmts.insertPrekey.run(req.user.id, o.kid, "opk", o.spki, null, now);
  // أغلفة الخصوصيات لكل جهاز نشط — بنيوياً فقط (الخادم لا يعرف محتواها)
  for (const w of wraps) {
    if (!w || typeof w.device_id !== "string" || !w.device_id.length || w.device_id.length > 64) {
      return res.status(400).json({ error: "bad wrap device" });
    }
    if (!/^(spk|opk):[A-Za-z0-9_-]{8,64}$/.test(String(w.pid || ""))) return res.status(400).json({ error: "bad wrap pid" });
    if (typeof w.payload !== "string" || !w.payload.length || w.payload.length > 2048
      || typeof w.iv !== "string" || !w.iv.length || w.iv.length > 64
      || typeof w.sender_pk !== "string" || !w.sender_pk.length || w.sender_pk.length > 200) {
      return res.status(400).json({ error: "bad wrap fields" });
    }
  }
  for (const w of wraps) {
    // الجهاز يجب أن يكون جهازًا مسجلًا للمالك نفسه — لا أغلفة لأجهزة غريبة
    if (!stmts.getDeviceForUser.get(w.device_id, req.user.id)) return res.status(400).json({ error: "unknown device" });
  }
  for (const w of wraps) stmts.upsertPrekeyWrap.run(req.user.id, w.device_id, w.pid, w.payload, w.iv, w.sender_pk, now);
  // قص الذخيرة فوق السقف: المستهلكة أقدمًا أولًا ثم غير المستهلكة الأقدم
  let c = stmts.countUnusedOpks.get(req.user.id).c;
  if (c > PREKEY_MAX_UNUSED_STORED) {
    stmts.pruneOldUsedOpks.run(req.user.id, c - PREKEY_MAX_UNUSED_STORED);
    c = stmts.countUnusedOpks.get(req.user.id).c;
  }
  while (c > PREKEY_MAX_UNUSED_STORED) {
    const old = stmts.pickUnusedOpk.get(req.user.id);
    if (!old) break;
    stmts.markOpkUsed.run(now, old.id);
    c--;
  }
  res.json({ ok: true, spk_kid: spkKid, unused_opks: c });
});
app.get("/api/prekeys/bundle", authRequired, security.bundleLimiter, (req, res) => {
  // حالة الذات (بلا استهلاك) — يعرف العميل ذخيرته قبل رفع دفعة جديدة
  if (req.query.self === "1") {
    const spk = stmts.currentSpk.get(req.user.id);
    // CR-004 (W5.2): تاريخ إنشاء SPK النشطة يمرر للعميل ليدوّرها بعد 90 يومًا
    return res.json({ exists: true, self: true, spk_kid: spk ? spk.kid : null, spk_created_at: spk ? spk.created_at : null, unused_opks: stmts.countUnusedOpks.get(req.user.id).c });
  }
  const pk = String(req.query.pk || "");
  if (!pk || pk.length > 220 || pk.length < 20) return res.status(400).json({ error: "bad pk" });
  const u = stmts.findUserByPublicKey.get(pk);
  if (!u) return res.json({ exists: false });
  const spk = stmts.currentSpk.get(u.id);
  if (!spk) return res.json({ exists: false });
  const sg = stmts.getSigningPubkey.get(u.id);
  // استهلاك OPK ذريًا: التحديث الشرطي used_at IS NULL يفشل للتزامن — من فاز يأخذ المفتاح
  // KWAEN-4 W4 (YJ4-003): لا استنزاف عن بُعد — إصدار OPK مرهون بنوافذ (زوج/طالب/هدف).
  // عند السقف تُعاد الحزمة بـSPK حصرًا (X3DH يعمل بلا OPK — opk:null حالة قائمة)
  // ولا يُستهلك مفتاح، والعميل يعلم عبر opk_capped أنه عليه الانتظار أو التأسيس بـSPK.
  let opk = null;
  const capped = !allowOpkIssue(req.user.id, u.id);
  if (!capped) {
    const cand = stmts.pickUnusedOpk.get(u.id);
    if (cand && stmts.markOpkUsed.run(Date.now(), cand.id).changes === 1) {
      opk = { kid: cand.kid, spki: cand.spki };
    }
  }
  res.json({
    exists: true,
    signing_pubkey: sg && sg.signing_pubkey ? sg.signing_pubkey : null,
    spk: { kid: spk.kid, spki: spk.spki, sig: spk.sig },
    opk,
    opk_capped: capped, // KWAEN-4 W4 (YJ4-003)
  });
});
app.get("/api/prekeys/priv-wrap", authRequired, (req, res) => {
  const pid = String(req.query.pid || "");
  if (!/^(spk|opk):[A-Za-z0-9_-]{8,64}$/.test(pid)) return res.status(400).json({ error: "bad pid" });
  // جهاز الجلسة الحي حصرًا — غلاف جهاز آخر يُرفض حتى لو كان من نفس الحساب
  const sess = req.auth.jti ? stmts.getSession.get(req.auth.jti) : null;
  const dev = sess && sess.device_id;
  if (!dev) return res.status(400).json({ error: "no device session" });
  const w = stmts.getPrekeyWrap.get(req.user.id, dev, pid);
  if (!w) return res.status(404).json({ error: "no wrap" });
  res.json({ payload: w.payload, iv: w.iv, sender_pk: w.sender_pk });
});

// TYB-6: معالج الأخطاء بعد كل المسارات — كان مسجلًا قبل مسارات /api/rooms/* فتجاوزتها
// أخطاؤها إلى المعالج الافتراضي لـExpress (يسرب كومة التتبع في الإنتاج)
// KWAEN-4 (BK-014): أي مسار API غير معروف يعيد JSON متجانس — كان الرد الافتراضي
// صفحة HTML «Cannot GET» تربك العملاء المتكاملة وتكشف بصمة الإطار
app.use("/api", (_req, res) => res.status(404).json({ error: "not found" }));
app.use(security.errorHandler);

// ===== Socket.IO =====
// BK-009 (W5.2): حارس مصافحات Socket.IO الفاشلة — الفحص قبل JWT/SQLite
// (15 فشل/دقيقة لكل عنوان موثوق) يمنع استنزاف CPU وSQLite بمصافحات مزيفة
const ioGuard = require("./socket-handshake-guard");
io.use((socket, next) => {
  const ip = ioGuard.ipFromHandshake(socket);
  if (!ioGuard.checkFail(ip)) return next(new Error("rate_limited"));
  const failAuth = () => { ioGuard.recordFail(ip); return next(new Error("unauthorized")); };
  const token = socket.handshake.auth?.token;
  if (!token) return failAuth();
  const p = verifyToken(token);
  if (!p) return failAuth();
  const user = stmts.findUserById.get(p.sub);
  if (!user) return failAuth();
  // إصلاح H-05: رمز صادر قبل رفع token_version (مثلًا بعد تغيير كلمة المرور) يُرفض
  if ((p.tv || 0) !== (user.token_version || 0)) return failAuth();
  // P0-2: الجلسة (jti) يجب أن تكون حية وغير مُبطلة
  if (!sessionValid(p, user)) return failAuth();
  // F5-ت24: اتصال socket = الجهاز حي — تحديث آخر ظهور للجهاز المرتبط بالجلسة
  try {
    const sess = p.jti ? stmts.getSession.get(p.jti) : null;
    if (sess && sess.device_id) stmts.touchDeviceSeen.run(Date.now(), sess.device_id, user.id);
    // v4-ع1: ختم هوية الجلسة/الجهاز على المقبس ليعرفها خطاف الإبطال الفوري
    socket.data.jti = p.jti || null;
    socket.data.deviceId = (sess && sess.device_id) || null;
  } catch { /* تحسين — فشله لا يمنع الاتصال */ }
  socket.user = user;
  // إصلاح M-01: عدّادان منفصلان — عاصفة مرشحات ICE أثناء مكالمة لا تستهلك حد الرسائل
  socket._msgCount = 0;
  socket._msgWindow = Date.now();
  socket._callCount = 0;
  socket._callWindow = Date.now();
  socket._evCount = 0; // جولة 2026-12 (R2-ث4): عدّاد الأحداث العامة (كتابة/قراءة/تعديل…)
  socket._evWindow = Date.now();
  next();
});

function checkSocketRate(socket) {
  const now = Date.now();
  if (now - socket._msgWindow > 10000) { socket._msgWindow = now; socket._msgCount = 0; }
  socket._msgCount++;
  if (socket._msgCount > 20) {
    socket.emit("message:rejected", { reason: "rate_limit" });
    return false;
  }
  return true;
}

// جولة 2026-12 (R2-ث4/RV-ع9): حد ناعم موحد لأحداث غير الرسائل (كتابة/انضمام/قراءة/تعديل/حذف)
// كانت بلا سقف — سكربت يبثها بسرعة الأسلاك فيغرق كل أعضاء الغرفة وقاعدة البيانات
function checkSoftRate(socket) {
  const now = Date.now();
  if (now - socket._evWindow > 10000) { socket._evWindow = now; socket._evCount = 0; }
  socket._evCount++;
  return socket._evCount <= 60;
}

function checkEphemeralOnlyRemoved() {} // إصلاح N-11: حذف الدالة الميتة — الاحتفاظ باسم موثق فارغ يمنع كسر أي مرجع قديم
void checkEphemeralOnlyRemoved;

// F4-ت1: تحقق الطابع المضبب من العميل — ضمن ±6 أيام من الآن وإلا زمن الخادم.
// الخادم يخزن الطابع المضبب فقط؛ لا يتوفر عنده الزمن الحقيقي لإرسال الرسالة.
const TS_WINDOW_MS = 6 * 86400000;
function plausibleClientTs(ts, now) {
  const t = Number(ts);
  return Number.isInteger(t) && t > 0 && Math.abs(t - now) <= TS_WINDOW_MS;
}

const presence = new Map(); // userId -> Set(socketId)
function broadcastPresence(userId, online) {
  const convs = db.prepare("SELECT conversation_id FROM conversation_members WHERE user_id = ?").all(userId);
  for (const c of convs) io.to("conv:" + c.conversation_id).emit("presence", { userId, online });
}

// ===== Calls (WebRTC signaling) — الوسائط تُنقل طرف-لطرف عبر DTLS-SRTP، الخادم يمرر الإشارات فقط =====
const activeCalls = new Map(); // userId -> peerUserId
// المرحلة 3-ت6 (تقييم): عرض المتصل المحفوظ لحل Glare — عرضا الطرفين المتزامنان
const callOfferByCaller = new Map(); // callerId -> { to, offer, video, sas, name }

// TYB-11: غرفة "user:<id>" لكل مستخدم عند الاتصال — توجيه O(1) عبر غرف Socket.IO
// بدل مسح كل المقابس المتصلة في كل إرسال (كان O(M×N): رسائل × مقابس)
function emitToUser(userId, event, payload, exceptSocketId = null) {
  const room = "user:" + userId;
  if (exceptSocketId) io.to(room).except(exceptSocketId).emit(event, payload);
  else io.to(room).emit(event, payload);
}
function userOnline(userId) {
  const room = io.sockets.adapter.rooms.get("user:" + userId);
  return Boolean(room && room.size > 0);
}
// درس المراجعة 2026-12-16 (العضو المُزال): كان يبقى في غرفة conv:<id> بعد إزالته
// فيستمر مستقبِلًا لأحداث الغرفة (typing/read/member:*/group-key:updated) رغم خروج عضويته.
// كل مقابس المستخدم (خريطة الحضور) تخرج من الغرفة فورًا — الإخراج قبل بث member:removed
// لبقية الأعضاء حتى لا يعيد الحدث نفسه إليه.
function leaveConvRooms(userId, convId) {
  const sids = presence.get(userId);
  if (!sids) return 0;
  let n = 0;
  for (const sid of sids) {
    const s = io.sockets.sockets.get(sid);
    if (s && s.rooms && s.rooms.has("conv:" + convId)) { s.leave("conv:" + convId); n++; }
  }
  return n;
}
function usersShareConversation(a, b) {
  const row = db.prepare(
    "SELECT COUNT(*) AS n FROM conversation_members a JOIN conversation_members b ON a.conversation_id = b.conversation_id WHERE a.user_id = ? AND b.user_id = ?"
  ).get(a, b);
  return row.n > 0;
}
// ت21: بصمة SAS تعبر الإشارات معتمة — سدس عشري 64 حرفًا أو undefined (التالفة تُقذف لا تُسقط المكالمة)
function validSas(sas) {
  return (typeof sas === "string" && /^[0-9a-f]{64}$/.test(sas)) ? sas : undefined;
}
function callBusyCheck(socket, to) {
  if (activeCalls.has(socket.user.id) || activeCalls.has(to)) {
    socket.emit("call:error", { reason: "busy" });
    return true;
  }
  return false;
}
function clearCall(a, b) { activeCalls.delete(a); activeCalls.delete(b); callOfferByCaller.delete(a); callOfferByCaller.delete(b); }

function checkCallRate(socket) {
  const now = Date.now();
  if (now - socket._callWindow > 10000) { socket._callWindow = now; socket._callCount = 0; }
  socket._callCount++;
  return socket._callCount <= 60; // مكالمات: ICE مرشحون كثيرون — حد مستقل عن الرسائل
}

io.on("connection", (socket) => {
  const uid = socket.user.id;
  metrics.inc("ws_connections");
  if (agentsRuntime) agentsRuntime.attach(socket); // أحداث الوكلاء: agent:run / agent:decide / agent:approvals
  if (!presence.has(uid)) presence.set(uid, new Set());
  presence.get(uid).add(socket.id);
  socket.join("user:" + uid); // TYB-11: غرفة المستخدم — أساس التوجيه O(1) في emitToUser/userOnline
  broadcastPresence(uid, true);

  const convs = db.prepare("SELECT conversation_id FROM conversation_members WHERE user_id = ?").all(uid);
  for (const c of convs) socket.join("conv:" + c.conversation_id);

  // إصلاح H-02: لا تسريب حضور عابر للمحادثات — المتصلون المعروضون لكل مستخدم
  // يُقتصر على من يشاركه محادثة واحدة على الأقل في قاعدة البيانات.
  const sharedIds = new Set(
    db.prepare(
      "SELECT DISTINCT b.user_id AS uid FROM conversation_members a JOIN conversation_members b ON a.conversation_id = b.conversation_id WHERE a.user_id = ?"
    ).all(uid).map((r) => r.uid)
  );
  socket.emit("presence:init",
    [...presence.keys()].filter(id => id !== uid && sharedIds.has(id)));

  socket.on("join", ({ conversationId }) => {
    if (!checkSoftRate(socket)) return;
    // v4-ع3: تحقق النوع — undefined/مصفوفة كانت تصل node:sqlite وترمي استثناء متزامنًا
    if (!Number.isInteger(conversationId)) return;
    if (stmts.isMember.get(conversationId, uid)) socket.join("conv:" + conversationId);
  });

  socket.on("message", (payload) => {
    if (!checkSocketRate(socket)) return;
    const { conversationId: convIdRaw, tk, ciphertext, iv, type, ephemeral_ttl, key_version, attachmentId, ts, localId } = payload || {};
    // جولة 2026-12 (RV-ع1): تحقق أنواع الحمولة السلكية — إطار بأنواع غريبة (كائن JSON في
    // ciphertext مثلًا) كان يصل node:sqlite ويُسقط الخادم كله. الآن يُرفض مبكرًا بصمت.
    if (!security.validMessageWire(payload)) return;
    // F4-ت4: التوجيه برمز معتم (tk) هو المسار الجديد؛ conversationId المباشر مسار توافق ترحيلي
    let conversationId = null;
    if (typeof tk === "string" && tk && tk.length <= 64 && /^[A-Za-z0-9_-]+$/.test(tk)) {
      const hit = stmts.resolveRoutingToken.get(tk, uid);
      if (hit) conversationId = hit.conversation_id;
    } else if (Number.isInteger(convIdRaw)) {
      conversationId = convIdRaw;
    }
    if (!conversationId || !ciphertext || !iv) return;
    if (!stmts.isMember.get(conversationId, uid)) return;

    const conv = stmts.convById.get(conversationId);
    if (!conv) return;

    if (conv.type !== "dm") {
      const kv = Number.isInteger(key_version) ? key_version : 1;
      if (kv !== conv.current_key_version) {
        socket.emit("message:rejected", { conversationId, reason: "key_version_mismatch", expected: conv.current_key_version, got: kv });
        return;
      }
    }

    if (attachmentId) {
      const att = stmts.getAttachment.get(attachmentId);
      if (!att || att.conversation_id !== conversationId) {
        socket.emit("message:rejected", { conversationId, reason: "bad_attachment" });
        return;
      }
    }

    // F4-ت5: dedupe — (المرسل، localId) موجود مسبقًا؟ ACK بمعرفه الأصلي بلا حفظ مكرر ولا بث ثاني
    let cleanLocalId = null;
    if (typeof localId === "string" && localId && localId.length <= 64 && /^[A-Za-z0-9_-]+$/.test(localId)) {
      cleanLocalId = localId;
      const dup = stmts.findMessageByLocal.get(uid, cleanLocalId);
      if (dup) {
        socket.emit("message:ack", { localId: cleanLocalId, id: dup.id, conversationId });
        return;
      }
    }

    // F4-ت1: الطابع المضبب من العميل إن كان معقولًا، وإلا زمن الخادم — لا زمن حقيقي آخر للإرسال
    const now = Date.now();
    const time = plausibleClientTs(ts, now) ? ts : now;

    const saved = saveMessage({
      conversationId, userId: uid, type: type || "text",
      ciphertext, iv, ephemeralTtl: (Number.isInteger(ephemeral_ttl) && ephemeral_ttl > 0) ? Math.min(ephemeral_ttl, MAX_EPHEMERAL_TTL_S) : 0,
      time, keyVersion: (Number.isInteger(key_version) && key_version > 0) ? key_version : 1, // v4-ع3: لا قيم خام تُربط بـSQLite
      attachmentId, localId: cleanLocalId,
    });
    metrics.inc("messages");
    // F4-ت4 + درس المراجعة 2026-12-16 (انتحال المرسل): senderId مُصادَقًا من جلسة
    // المقابس على الطريق — كان المستقبل يأخذ env.f من داخل الحمولة المشفرة على ثقله،
    // فأي عضو مجموعة يستطيع نسبة رسالة لغيره. المحادثة/النوع/الاسم تبقى معتمة.
    // بث لكل عضو برمز توجيهه الخاص — المظروف الخارجي {tk, ct, iv, id, time, senderId}
    // المرسل نفسه يستلم نسخته (mine) ليظهر صدى رسالته كما قبل.
    const memberRows = db.prepare(
      "SELECT user_id FROM conversation_members WHERE conversation_id = ?"
    ).all(conversationId);
    // TYB-11: فحص الاتصال عبر غرفة المستخدم — بلا مسح شامل للمقابس في كل رسالة
    const isOnline = (id) => { const r = io.sockets.adapter.rooms.get("user:" + id); return !!(r && r.size > 0); };
    for (const mm of memberRows) {
      const isSender = mm.user_id === uid;
      let tkOut = null;
      try { tkOut = ensureRoutingToken(conversationId, mm.user_id); } catch { tkOut = null; }
      const wire = {
        tk: tkOut,
        ciphertext: saved.ciphertext, iv: saved.iv,
        id: saved.id, time: saved.time,
        senderId: uid,
        ephemeral_ttl: saved.ephemeral_ttl, key_version: saved.key_version,
        attachmentId: saved.attachmentId, mine: isSender,
      };
      if (isOnline(mm.user_id)) {
        emitToUser(mm.user_id, "message", wire);
      } else if (!isSender) {
        // F4-ت25: دفع مجمّع لغير المتصلين — نافذة زمنية قصيرة تجمع الرسائل في ملخص واحد
        push.queueBatched(mm.user_id, {
          title: "يجيب",
          body: "رسالة جديدة",
          data: { tk: tkOut ? String(tkOut) : "", messageId: String(saved.id) },
        });
      }
    }
    // F4-ت5: إشعار وصول مؤكد للمرسل — يُنظّف الصندوق الصادر عميليًا
    if (cleanLocalId) socket.emit("message:ack", { localId: cleanLocalId, id: saved.id, conversationId });

    // P1 (مراجعة 2026-12-20): مؤقت في الذاكرة للزوالية القصيرة فقط (≤ 60 ثانية) لتجربة
    // لحظية — ما زاد يتولاه الكنس الدوري sweepOnce عبر expires_at دون مؤقتات لأيام في RAM
    if (saved.ephemeral_ttl > 0 && saved.ephemeral_ttl <= 60) {
      setTimeout(() => {
        stmts.deleteMessage.run(saved.id);
        purgeOrphanAttachments([saved.attachmentId]); // TYB-10: مرفق الزوالية لا يبقى يتيمًا
        io.to("conv:" + conversationId).emit("message:deleted", { id: saved.id });
      }, saved.ephemeral_ttl * 1000).unref();
    }
  });

  socket.on("message:delete", ({ messageId }) => {
    if (!checkSoftRate(socket)) return;
    if (!Number.isInteger(messageId)) return;
    const row = stmts.getMessage.get(messageId);
    if (!row) return;
    // KWAEN-4 W4 (YJ4-004): من غادر المحادثة لا يحذف رسائله فيها — العضوية قبل
    // الملكية حتى لا يكشف المسار وجود رسالة لغريب عن المحادثة (نفس نمط الرفض not_owner)
    if (!stmts.isMember.get(row.conversation_id, uid)) {
      socket.emit("message:rejected", { reason: "not_member" });
      return;
    }
    if (row.sender_id !== uid) {
      socket.emit("message:rejected", { reason: "not_owner" });
      return;
    }
    stmts.deleteMessage.run(messageId);
    purgeOrphanAttachments([row.attachment_id]); // TYB-10: مرفق الرسالة المحذوفة لا يبقى يتيمًا
    io.to("conv:" + row.conversation_id).emit("message:deleted", { id: messageId });
  });

  socket.on("message:edit", ({ messageId, ciphertext, iv }) => {
    if (!checkSoftRate(socket)) return;
    // جولة 2026-12 (RV-ع2): نفس درس الحمولات — سلاسل حصرًا قبل لمس قاعدة البيانات
    if (!Number.isInteger(messageId)) return;
    if (typeof ciphertext !== "string" || !ciphertext || ciphertext.length > security.WIRE_CIPHER_MAX) return;
    if (typeof iv !== "string" || !iv) return;
    const row = stmts.getMessage.get(messageId);
    if (!row) return;
    // KWAEN-4 W4 (YJ4-004): التعديل يتطلب عضوية حية — لا كتابة وبث بعد المغادرة
    if (!stmts.isMember.get(row.conversation_id, uid)) return socket.emit("message:rejected", { reason: "not_member" });
    if (row.sender_id !== uid) return socket.emit("message:rejected", { reason: "not_owner" });
    if (row.type !== "text") return socket.emit("message:rejected", { reason: "cannot_edit_file" });
    const now = Date.now();
    stmts.updateMessage.run(ciphertext, iv, now, messageId);
    // WS-X: senderId + keyVersion في البث — يحتاجهما فك الغلاف المربوط بـ AAD لدى المستقبلين
    io.to("conv:" + row.conversation_id).emit("message:edited", {
      id: messageId, ciphertext, iv, edited_at: now,
      senderId: row.sender_id, keyVersion: row.key_version || 1,
    });
  });

  socket.on("typing", ({ conversationId, isTyping }) => {
    if (!checkSoftRate(socket)) return;
    // v4-ع3: تحقق النوع قبل أي ربط SQLite (نفس صنف RV-ع1)
    if (!Number.isInteger(conversationId)) return;
    // إصلاح N-01 (مراجعة v2.0): فحص العضوية — كان البث إلى الغرفة ممكنًا بلا انتساب
    if (!stmts.isMember.get(conversationId, uid)) return;
    socket.to("conv:" + conversationId).emit("typing", {
      conversationId, userId: uid, name: socket.user.username, isTyping: !!isTyping,
    });
  });

  socket.on("read", ({ conversationId, messageId }) => {
    if (!checkSoftRate(socket)) return;
    // v4-ع3: تحقق النوع قبل أي ربط SQLite (نفس صنف RV-ع1)
    if (!Number.isInteger(conversationId)) return;
    // إصلاح N-01 (مراجعة v2.0): فحص العضوية — لا أحداث قراءة في غرف أجنبية
    if (!stmts.isMember.get(conversationId, uid)) return;
    // إصلاح: لا يقبل معرّف رسالة اعتباطيًا — كان يمكن رفع last_read_id إلى رقم خيالي
    if (!Number.isInteger(messageId) || messageId < 0) return;
    const max = stmts.lastMsgId.get(conversationId);
    if (!max || !max.m || messageId > max.m) return;
    // KWAEN-4 W4 (YJ4-005): المعرف يجب أن ينتمي لهذه المحادثة — معرف أجنبي من
    // محادثة أخرى ضمن السقف كان يرفع last_read_id مزيفًا (0 = تصفير مقبول)
    if (messageId > 0) {
      const mrow = stmts.getMessage.get(messageId);
      if (!mrow || mrow.conversation_id !== conversationId) return;
    }
    db.prepare("UPDATE conversation_members SET last_read_id = ? WHERE conversation_id = ? AND user_id = ?")
      .run(messageId, conversationId, uid);
    socket.to("conv:" + conversationId).emit("read", { conversationId, userId: uid, messageId });
    // F5-ت9: مزامنة حالة القراءة بين أجهزة المالك نفسه — بقية أجهزته تعلم أن الحساب قرأ حتى هنا
    emitToUser(uid, "read:sync", { conversationId, messageId }, socket.id);
  });

  // ===== Call signaling =====
  // درس المراجعة 2026-12-16 (مفاتيح وسائط لكل مكالمة): mn = nonce سدس-عشري 64 حرفًا
  // يمرر معتمًا كجزء من الإشارات (يولده كل طرف محليًا) — يدخل ملح HKDF للمفاتيح فلا
  // تكرار IV عبر المكالمات. الغياب = عميل قديم = سلوك قديم.
  const validMn = (mn) => (typeof mn === "string" && /^[0-9a-f]{64}$/.test(mn)) ? mn : undefined;
  socket.on("call:offer", ({ to, offer, video, sas, mn }) => {
    if (!checkCallRate(socket)) return;
    if (!Number.isInteger(to) || to === uid || !offer || offer.type !== "offer" || typeof offer.sdp !== "string" || offer.sdp.length > 65536) return;
    if (!usersShareConversation(uid, to)) return socket.emit("call:error", { reason: "forbidden" });
    if (!userOnline(to)) return socket.emit("call:error", { reason: "offline" });
    const callerMn = validMn(mn);
    // المرحلة 3-ت6 (تقييم): تخزين عرض المتصل الحالي أولًا — قد يكون هو الفائز في الـglare
    callOfferByCaller.set(uid, { to, offer, video: !!video, sas: validSas(sas), mn: callerMn, name: socket.user.username });
    // Glare — الطرفان عرضا معًا؛ الأصغر معرفًا يتنازل ويستقبل عرض الأكبر المحفوظ
    if (activeCalls.get(uid) === to && activeCalls.get(to) === uid) {
      const loser = Math.min(uid, to), winner = Math.max(uid, to);
      const w = callOfferByCaller.get(winner);
      if (!w) return socket.emit("call:error", { reason: "busy" });
      emitToUser(loser, "call:error", { reason: "glare" });
      emitToUser(loser, "call:incoming", { from: winner, name: w.name, offer: w.offer, video: w.video, sas: w.sas, mn: w.mn });
      return;
    }
    if (callBusyCheck(socket, to)) return;
    activeCalls.set(uid, to);
    activeCalls.set(to, uid);
    emitToUser(to, "call:incoming", { from: uid, name: socket.user.username, offer, video: !!video, sas: validSas(sas), mn: callerMn });
  });

  socket.on("call:answer", ({ to, answer, sas, mn }) => {
    if (!checkCallRate(socket)) return;
    if (activeCalls.get(uid) !== to) return;
    // تدقيق التقرير الخارجي (P2): توحيد سقف SDP مع call:offer/call:renegotiate
    // — كانت الإجابة تقبل حمولة من أي طول في مسار حساس للموارد.
    if (!answer || answer.type !== "answer" || typeof answer.sdp !== "string" || answer.sdp.length > 65536) return;
    callOfferByCaller.delete(to); // المرحلة 3-ت6: عرض المتصل لم يعد لاحقًا بعد القبول
    emitToUser(to, "call:answered", { from: uid, answer, sas: validSas(sas), mn: validMn(mn) });
    // مزامنة بقية نوافذ نفس المستخدم (قبلت من نافذة — أغلق الرنين في الأخرى)
    emitToUser(uid, "call:taken", { from: uid }, socket.id);
  });

  socket.on("call:ice", ({ to, candidate }) => {
    if (!checkCallRate(socket)) return;
    if (activeCalls.get(uid) !== to) return;
    if (!candidate || typeof candidate !== "object" || typeof candidate.candidate !== "string") return;
    // v4-ع6: سقف طول مرشح ICE — كان بلا حد فيمرر ~1MB لكل نداء إلى الضحية أثناء المكالمة
    if (candidate.candidate.length > 2048) return;
    if (candidate.sdpMid != null && (typeof candidate.sdpMid !== "string" || candidate.sdpMid.length > 100)) return;
    if (candidate.sdpMLineIndex != null && (!Number.isInteger(candidate.sdpMLineIndex) || candidate.sdpMLineIndex < 0 || candidate.sdpMLineIndex > 999)) return;
    emitToUser(to, "call:ice", { from: uid, candidate });
  });

  // المرحلة 3-ت6 (تقييم): إعادة تفاوض (ICE Restart) — محروسة بمكالمة نشطة وسقف SDP
  socket.on("call:renegotiate", ({ to, offer }) => {
    if (!checkCallRate(socket)) return;
    if (!Number.isInteger(to) || activeCalls.get(uid) !== to) return;
    if (!offer || offer.type !== "offer" || typeof offer.sdp !== "string" || offer.sdp.length > 65536) return;
    emitToUser(to, "call:renegotiate", { from: uid, offer });
  });

  socket.on("call:reject", ({ to }) => {
    // إصلاح: لا إذاع أحداث مكالمة لمستخدم بلا مكالمة قائمة معه — كان أي مصادق
    // يستطيع إرسال "رفض/انتهاء/إلغاء" وهمي لأي مستخدم آخر بلا علاقة
    if (activeCalls.get(uid) !== to) return;
    clearCall(uid, to);
    emitToUser(to, "call:rejected", { from: uid });
  });

  socket.on("call:end", ({ to }) => {
    if (activeCalls.get(uid) !== to) return;
    clearCall(uid, to);
    emitToUser(to, "call:ended", { from: uid });
  });

  socket.on("call:cancel", ({ to }) => {
    if (activeCalls.get(uid) !== to) return;
    clearCall(uid, to);
    emitToUser(to, "call:cancelled", { from: uid });
  });

  socket.on("disconnect", () => {
    presence.get(uid)?.delete(socket.id);
    if (presence.get(uid)?.size === 0) { presence.delete(uid); broadcastPresence(uid, false); }
    // إن قطع أثناء مكالمة: أبلغ الطرف الآخر
    const peer = activeCalls.get(uid);
    if (peer !== undefined) { clearCall(uid, peer); emitToUser(peer, "call:ended", { from: uid }); }
  });
});

// ===== W4: حراس الإقلاع التشغيلية — opt-in، السلوك الافتراضي محفوظ كما هو =====
// P0-9 (OP-002): رفض إقلاع بلا قرص مثبت — القرص الرقيق يفقد كل شيء عند إعادة
// النشر وكان يحدث بصمت. المشرف يضع علامة مرة واحدة على القرص الدائم:
//   touch "$DATA_DIR/.yijeeb-persistent-disk"
if (process.env.YIJEEB_REQUIRE_PERSISTENT_DISK === "1") {
  const marker = path.join(path.dirname(dbPath), ".yijeeb-persistent-disk");
  if (!fs.existsSync(marker)) {
    console.error(JSON.stringify({
      t: new Date().toISOString(), lvl: "fatal", src: "boot-guard",
      msg: "persistent disk marker missing: " + marker,
      hint: "mount a persistent disk at DATA_DIR then create the marker file, or unset YIJEEB_REQUIRE_PERSISTENT_DISK after understanding the data-loss risk",
    }));
    process.exit(78);
  }
}
// P1-11 (OP-013/AR-1): إيجار النسخة الواحدة — الحالة الذاكرية (المحددات، حارس OPK،
// حجوزات المكالمات، توقيعات TOTP) تكسر صمتًا مع نسخة ثانية على نفس القاعدة (ADR-010)
if (process.env.YIJEEB_INSTANCE_LEASE === "1") {
  const lease = acquireInstanceLease({ db, ttlMs: 90000 });
  if (!lease.ok) {
    console.error(JSON.stringify({
      t: new Date().toISOString(), lvl: "fatal", src: "instance-lease",
      msg: "refusing to start: another instance holds the lease on this database",
      holder: lease.holder || null, reason: lease.reason,
    }));
    console.error("رفض الإقلاع: نسخة أخرى تحمل إيجار هذه القاعدة (P1-11). أوقف النسخة الأولى، أو انتظر انتهاء مهلة الإيجار إن كانت العملية ماتت، أو أزل YIJEEB_INSTANCE_LEASE بعد فهم مخاطرة الحالة الذاكرية.");
    process.exit(78);
  }
  lease.heartbeatStart(30000);
  const releaseLease = () => lease.release();
  process.on("SIGTERM", releaseLease);
  process.on("SIGINT", releaseLease);
  process.on("exit", releaseLease);
}

const PORT = process.env.PORT || 3000;
// ADR-010 ت1: إرفاق محول المقابس عبر Redis **قبل الاستماع** — بحيث لا يجيب /health
// قبل اكتمال الإرفاق (كان الغياب يجعل المحول كودًا ميتًا واختبار البوابة يفشل على
// أول تشغيل حقيقي). بلا REDIS_URL يعلن الحفظ ويمر فورًا؛ فشل الاتصال بعد محاولاته
// المحدودة يُسجل ويتابع بلا محول — ومخزن العدّادات (ت2) fail-closed مستقل عنه.
(async () => {
  try {
    await scaling.attachAdapter(io);
  } catch (e) {
    console.error("[scaling] تعذر إرفاق محول المقابس — تتابع بلا محول:", (e && e.message) || e);
  }
  server.listen(PORT, () => {
    console.log(`Yijeeb chat on http://localhost:${PORT}`);
    console.log(`DB: ${dbPath}`);
  });
})();

// P1-5: حلقة المراقبة الدورية — فحص DB/ذاكرة/مساحة/أخطاء + تنبيهات (webhook أو سجل)
if ((process.env.ALERTS_ENABLED || "1") !== "0") {
  alerts.startMonitoring({ db, dbPath, counters: metrics.counters });
}

// إصلاح H-03/M-08: مسح دوري — رسائل زوالية منتهية وقصص منتهية تُحذف من القاعدة
// حتى بعد إعادة التشغيل (المؤقت في الذاكرة وحده يفقد المهام عند restart فتنجو الزوالية)
// TYB-10: تنظيف المرفقات اليتيمة — حذف صف الرسالة لا يحذف صف المرفق ولا الملف على القرص
// (حتى 30MB لكل مرفق يتيمة تبقى للأبد). يُحذف المرفق فقط إن لم يعد أي رسالة تشير إليه
// (مرفق مشترك بين رسالتين ينجو)، ومعرفات خارج نمط hex-32 تُتجاهل (تحصين H2).
function purgeOrphanAttachments(attachmentIds) {
  const ids = [...new Set((Array.isArray(attachmentIds) ? attachmentIds : [attachmentIds])
    .filter((x) => typeof x === "string" && ATTACH_ID_RE.test(x)))];
  for (const id of ids) {
    try {
      if (db.prepare("SELECT 1 FROM messages WHERE attachment_id = ? LIMIT 1").get(id)) continue;
      db.prepare("DELETE FROM attachments WHERE id = ?").run(id);
      fs.promises.unlink(path.join(UPLOAD_DIR, id + ".bin")).catch(() => {});
    } catch (e) { console.error("[attachments-purge]", e.message); }
  }
}

// المرحلة 2 (تقييم): دورة الكنس قابلة للضبط + كنس إقلاع فوري يلتقط ما انتهى أو
// ما صار يتيمًا أثناء التوقف (كان أول كنس ينتظر 10 دقائق بعد الإقلاع)
const SWEEP_MS = Math.max(500, Number(process.env.SWEEP_MS || 60 * 1000)); // P1: دورة دقيقة — الزوالية فوق 60 ثانية تعتمد عليها
const ORPHAN_GRACE_MS = Math.max(0, Number(process.env.ORPHAN_GRACE_MS || 24 * 3600 * 1000));
function sweepOnce() {
  try {
    const now = Date.now();
    const expired = db.prepare("SELECT attachment_id FROM messages WHERE ephemeral_ttl > 0 AND expires_at <= ?").all(now);
    db.prepare("DELETE FROM messages WHERE ephemeral_ttl > 0 AND expires_at <= ?").run(now);
    db.prepare("DELETE FROM stories WHERE expires_at <= ?").run(now);
    // TYB-10 التوسعة: مرفقات لم تشير إليها أي رسالة أبدًا (انقطع الحفظ بعد الرفع)
    // تُكنس بعد مهلة — الفهرس الجزئي idx_msg_eph يجعل مسح الزوالية رخيصًا
    for (const a of db.prepare("SELECT a.id FROM attachments a LEFT JOIN messages m ON m.attachment_id = a.id WHERE m.id IS NULL AND a.created_at <= ?").all(now - ORPHAN_GRACE_MS)) {
      try {
        db.prepare("DELETE FROM attachments WHERE id = ?").run(a.id);
        fs.promises.unlink(path.join(UPLOAD_DIR, a.id + ".bin")).catch(() => {});
      } catch (e) { console.error("[sweep-orphan]", e.message); }
    }
    purgeOrphanAttachments(expired.map((r) => r.attachment_id)); // TYB-10: مرفقات الزوالية الممسوحة
    // جولة المراجعة 2026-12-17: كنس مدخلات حارس 2FA المنتهية — الخريطة كانت تنمو
    // بلا كنس (clearExpired معرَّف بلا مستدعٍ)؛ كل مسح دوري يرمي الصفوف الميتة
    try { mfaGuard.clearExpired(now); } catch { /* تحسين — فشله لا يمنع الكنس */ }
    // KWAEN-4 (DB-011): احتفاظ الجلسات — المُبطلة أقدم من 30 يومًا تُحذف؛ ip/user_agent
    // كانت تبقى صفوفًا دائمة بلا أي سقف احتفاظ عكس سياسة الحد التشغيلي المعلن
    try { stmts.deleteRevokedSessionsBefore.run(now - 30 * 86400000); } catch { /* تحسين */ }
  } catch (e) { console.error("[sweep]", e.message); }
}
sweepOnce(); // كنس الإقلاع
setInterval(sweepOnce, SWEEP_MS).unref();

// إصلاح N-09 (مراجعة v2.0): إغلاق رشيق عند SIGTERM/SIGINT — يشمل إطار الوكلاء (agents.db)
function gracefulShutdown(sig) {
  console.log(`[shutdown] ${sig} — إغلاق رشيق…`);
  if (backupTimer) { clearInterval(backupTimer); backupTimer = null; }
  if (agentsRuntime) { try { agentsRuntime.stop(); } catch { /* أُغلق سابقًا */ } }
  // KWAEN-4 (OP-004): إغلاق مقابس WebSocket الحية — بلاها لا يكتمل server.close()
  // أبدًا ويُقتل العملية قسرًا بعد 5 ثوانٍ فيقطع الاتصال بلا أحداث إنهاء
  try { io.close(); } catch { /* قد يكون مغلقالً */ }
  server.close(() => {
    // KWAEN-4 (OP-004): دمج WAL في الملف قبل الخروج — نافذة استعادة أضيق عند إعادة التشغيل
    try { db.exec("PRAGMA wal_checkpoint(TRUNCATE)"); } catch { /* ليس حرجًا — WAL آمن */ }
    process.exit(0);
  });
  scaling.shutdown(); // ADR-010 ت1: إغلاق عملاء Redis — بلا عملاء يُحسم فورًا
  setTimeout(() => process.exit(0), 5000).unref();
}
process.on("SIGTERM", () => gracefulShutdown("SIGTERM"));
process.on("SIGINT", () => gracefulShutdown("SIGINT"));

// P1 (مراجعة 2026-12-20): خطأ غير ملتقط يُسجّل بنيويًا ثم خروج رشيق — استمرار العملية
// بعد استثناء يترك معاملات SQLite وخرائط الذاكرة بحالة متناقضة؛ docker-compose مضبوط
// بـrestart: unless-stopped فيعيد تشغيل العملية نظيفة. الخط الأول تحقق الحمولات أعلاه.
process.on("uncaughtException", (err) => {
  console.error(JSON.stringify({ t: new Date().toISOString(), lvl: "fatal", err: String((err && err.stack) || err).slice(0, 2000) }));
  if (agentsRuntime) { try { agentsRuntime.stop(); } catch { /* أُغلق سابقًا */ } }
  server.close(() => process.exit(1));
  setTimeout(() => process.exit(1), 5000).unref();
});
process.on("unhandledRejection", (err) => {
  console.error(JSON.stringify({ t: new Date().toISOString(), lvl: "unhandledRejection", err: String((err && err.stack) || err).slice(0, 2000) }));
});

// تصدير للاختبارات التكاملية (node --test) — لا يؤثر على التشغيل المباشر
module.exports = { app, server, io, purgeOrphanAttachments }; // الأخيرة: TYB-10 للاختبارات
