"use strict";
/* ============================================================
   DB-014 (W5.2 — مراجعة 2026-12-21 مُتحقق حيًا على main@2af86e9):
   محو بيانات المستخدم في agents.db كان خارج معاملة حذف الحساب وبصمتًا
   عند فشله (catch → console.error فقط). انهيار الخادم بين COMMIT والمحو
   كان يضيع حق المحو (PDPL) للأبد، وفشل عابر (runtime غير جاهز/قفل
   قاعدة) كان يضيع بلا إعادة محاولة ولا أي مرئية تشغيلية.
   العقد (نمط Outbox): نية المحو تُسجَّل في db_meta **داخل نفس معاملة
   DELETE /api/account** قبل COMMIT — إما تُلتزم النية مع الحذف أو لا
   يُحذف الحساب أصلًا. بعد الالتزام يُصرَف الطابور فورًا، وأي فشل يبقى
   محفوظًا لإعادة محاولة دورية (5 دقائق، مؤقت unref لا يمنع الخروج)
   ويظهر في /health/deep عبر فحص pending_agent_purges في alerts.
   قراءة الطابور متسامحة (جدول/قيمة غائبة = صفر معلق) لأن جدول db_meta
   نواة v8 والغياب في قاعدة حية يعني قاعدة لم تُرحّل — والكتابة داخل
   المعاملة تفشل صراحةً فيمنع الحذف نفسه (fail-closed على الكتابة).
   اختبارات: server/tests/w5-2-agent-purge-queue.test.js — node:sqlite
   حقيقية بلا محاكاة: التزام داخل معاملة، فشل يبقى، صحة يصرف، تكرار
   يُدمج، مدخلات شاذة تُرفض، والفحص التشغيلي في alerts يرصد الدقة.
   ============================================================ */
const PURGE_KEY = "pending_agent_purges";
const RETRY_INTERVAL_MS = 5 * 60 * 1000;

function createAgentPurgeQueue({ db, getRuntime, logger = console, retryMs = RETRY_INTERVAL_MS } = {}) {
  if (!db) throw new Error("agent-purge-queue: db مطلوب");

  function readPending() {
    try {
      const row = db.prepare("SELECT value FROM db_meta WHERE key = ?").get(PURGE_KEY);
      const list = row && row.value ? JSON.parse(row.value) : [];
      return Array.isArray(list) ? list.filter((id) => Number.isInteger(id) && id > 0) : [];
    } catch { return []; }
  }

  function writePending(list) {
    const uniq = Array.from(new Set(list.filter((id) => Number.isInteger(id) && id > 0)));
    db.prepare(
      "INSERT INTO db_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
    ).run(PURGE_KEY, JSON.stringify(uniq));
  }

  // يُستدعى داخل معاملة حذف الحساب قبل COMMIT — يشارك المعاملة نفسها
  function enqueue(userId) {
    if (!Number.isInteger(userId) || userId <= 0) return false;
    const cur = readPending();
    if (!cur.includes(userId)) { cur.push(userId); writePending(cur); }
    return true;
  }

  // يحاول المحو لكل طلب معلق — يعيد عدد ما بقي معلقًا (0 = صرف كامل)
  function drain() {
    const runtime = typeof getRuntime === "function" ? getRuntime() : null;
    if (!runtime || typeof runtime.purgeUser !== "function") return readPending().length;
    const cur = readPending();
    if (!cur.length) return 0;
    const remaining = [];
    for (const uid of cur) {
      try { runtime.purgeUser(uid); }
      catch (e) {
        remaining.push(uid);
        try {
          logger.warn(JSON.stringify({ t: new Date().toISOString(), lvl: "warn", src: "agents-purge", uid, err: e && e.message }));
        } catch { /* التسجيل اختياري — المحو لا يتعطل بسببه */ }
      }
    }
    if (remaining.length !== cur.length) writePending(remaining);
    return remaining.length;
  }

  const timer = setInterval(() => { try { drain(); } catch { /* الدورة الدورية لا تقتل العملية */ } }, retryMs);
  if (typeof timer.unref === "function") timer.unref();

  return { enqueue, drain, readPending, stop: () => clearInterval(timer) };
}

module.exports = { createAgentPurgeQueue, PURGE_KEY, RETRY_INTERVAL_MS };
