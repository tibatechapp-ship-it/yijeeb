"use strict";
/* ============================================================
   KWAEN-4 W4 (P1-11 / OP-013 / AR-1): حارس النسخة الواحدة — إيجار إقلاعي
   في db_meta يرفض نسخة ثانية على نفس قاعدة البيانات برسالة واضحة.
   السبب: الخادم يحمل حالة ذكرية متعمدة (محددات المعدل، حارس OPK،
   حجوزات المكالمات، توقيعات TOTP، صفوف الرفض) — نسختان تتقاسمانها
   بصمت فيكسران الضمانات (ADR-010: سقف النسخة الواحدة).
   التصميم (خارطة الطريق P1-11 حرفيًا): إيجار بمهلة في db_meta،
   نبضة دورية تجدّده، والحذف عند الخروج النظيف؛ الإيجار المنتهي
   (عملية ماتت بلا تحرير) قابل لل takeover فلا حبس بعد انهيار.
   opt-in عبر YIJEEB_INSTANCE_LEASE=1 حتى لا يغير سلوك الاختبارات
   والنشرات المتعددة المقصودة — compose/self-host يفعّله افتراضيًا.
   ============================================================ */

const LEASE_KEY = "instance_lease";

function acquireInstanceLease({ db, ttlMs = 90000, ownerId = null, now = Date.now() }) {
  if (!db || typeof db.prepare !== "function") {
    return { ok: false, reason: "no db handle" };
  }
  const owner = ownerId || ("lease-" + Math.random().toString(36).slice(2, 12));
  const get = db.prepare("SELECT value FROM db_meta WHERE key = ?");
  const set = db.prepare("INSERT INTO db_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value");

  try {
    // ذرية القراءة ثم الكتابة عبر معاملة فورية — سباق نسختين تتقابل في نفس اللحظة
    // يحسمه BEGIN IMMEDIATE: من أقفل القاعدة أولًا يقرأ قبل أن يكتب الآخر
    db.exec("BEGIN IMMEDIATE");
    try {
      const row = get.get(LEASE_KEY);
      if (row && row.value) {
        let cur = null;
        try { cur = JSON.parse(row.value); } catch { cur = null; }
        if (cur && typeof cur.expires_at === "number" && cur.expires_at > now) {
          db.exec("ROLLBACK");
          return {
            ok: false,
            reason: "lease held",
            holder: { pid: cur.pid, owner: cur.owner, expires_at: cur.expires_at, host: cur.host || null },
          };
        }
        // إيجار منتهي (عملية ماتت بلا تحرير) — takeover مشروع
      }
      set.run(LEASE_KEY, JSON.stringify({ owner, pid: process.pid, host: process.env.HOSTNAME || null, expires_at: now + ttlMs }));
      db.exec("COMMIT");
    } catch (e) {
      try { db.exec("ROLLBACK"); } catch { /* */ }
      throw e;
    }
  } catch (e) {
    return { ok: false, reason: "lease transaction failed: " + String((e && e.message) || e) };
  }

  let timer = null;
  let released = false;
  const renew = () => {
    if (released) return;
    try {
      // تجديد بشرط الملكية — سباق الاستحواذ المنتهي لا يطغى على مالك حي
      const upd = db.prepare(
        "UPDATE db_meta SET value = ? WHERE key = ? AND json_extract(value, '$.owner') = ?"
      ).run(JSON.stringify({ owner, pid: process.pid, host: process.env.HOSTNAME || null, expires_at: Date.now() + ttlMs }), LEASE_KEY, owner);
      if (upd.changes !== 1) {
        // خسرنا الإيجار (takeover بعد فقدان النبضة) — رسالة واضحة ثم خروج يديره المشرف
        console.error(JSON.stringify({ t: new Date().toISOString(), lvl: "fatal", src: "instance-lease", msg: "lease lost to another holder" }));
        process.exit(78);
      }
    } catch { /* نبضة فاشلة عابرة — المحاولة القادمة تعيد */ }
  };

  return {
    ok: true,
    owner,
    heartbeatStart(intervalMs = 30000) {
      if (timer) return;
      timer = setInterval(renew, intervalMs);
      if (typeof timer.unref === "function") timer.unref();
    },
    release() {
      if (released) return;
      released = true;
      if (timer) clearInterval(timer);
      try {
        db.prepare("DELETE FROM db_meta WHERE key = ? AND json_extract(value, '$.owner') = ?").run(LEASE_KEY, owner);
      } catch { /* إيجار يتيم ينتهي بمهلته */ }
    },
  };
}

function _clearLeaseForTests(db) {
  try { db.prepare("DELETE FROM db_meta WHERE key = ?").run(LEASE_KEY); } catch { /* */ }
}

module.exports = { acquireInstanceLease, _clearLeaseForTests, LEASE_KEY };
