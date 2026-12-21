"use strict";
/* سجل التدقيق (Audit Ledger) — سلسلة هاش تشفيرية + نقاط ارتكاز موقّعة HMAC.
   كل حدث (سياسة/موافقة/تنفيذ/تحقق) يُكتب هنا بلا استثناء، ويُخزَّن في
   agents.db (node:sqlite) فيبقى عبر إعادة التشغيل — تحسين إنتاجي عن
   نسخة wakil التي كانت داخل الذاكرة. أي عبث لاحق يُكشف بإعادة حساب السلسلة.
   (نفس عقود wakil core/ledger.py مع تخزين دائم) */
const crypto = require("crypto");
const { utcnow } = require("./models");

class AuditLedger {
  constructor(store, anchorKey = null) {
    this.store = store;
    this.ANCHOR_EVERY = 10;
    // مفتاح ارتكاز: من البيئة إن وُجد، وإلا يولَّد مرة ويُحفظ في agents.db
    let key = anchorKey || process.env.AGENTS_ANCHOR_KEY || null;
    if (key) key = Buffer.from(String(key), "hex");
    if (!key || key.length === 0) {
      const saved = store.getMeta("ledger_anchor_key");
      if (saved) key = Buffer.from(saved, "hex");
      else {
        key = crypto.randomBytes(32);
        store.setMeta("ledger_anchor_key", key.toString("hex"));
      }
      // تدقيق التقرير الخارجي (P2): الارتكاز داخل القاعدة يضعف استقلالية الدليل —
      // من يعدل القاعدة ومفتاحها قد يعيد بناء التوقيعات. الوضع مقبول للتشغيل
      // الفردي (بلا KMS) لكنه يجب أن يكون مرئيًا: عيّن AGENTS_ANCHOR_KEY خارجيًا.
      try { console.warn("[agents] مفتاح ارتكاز سجل التدقيق محفوظ داخل agents.db — استقلالية الدليل أضعف. عيّن AGENTS_ANCHOR_KEY في البيئة لفصل المفتاح عن القاعدة."); } catch { /* */ }
    }
    this._anchorKey = key;
    // رأس السلسلة يُقرأ من آخر حدث فعلي في القاعدة — تستمر السلسلة عبر إعادة
    // الإقلاع بلا كسر (كان يبدأ من GENESIS ثانيةً فيكسر الفحص — أصلحه الاختبار)
    const head = store.ledgerHead();
    this._prevHash = head ? head.hash : "GENESIS";
  }

  _computeHash(seq, kind, actor, ts, payload, prev) {
    const blob = JSON.stringify({ seq, kind, actor, ts, payload });
    return crypto.createHash("sha256").update(prev + "|" + blob, "utf8").digest("hex");
  }

  append(kind, actor, payload = {}) {
    const seq = this.store.nextLedgerSeq();
    const ts = utcnow();
    const prev = this._prevHash;
    const evHash = this._computeHash(seq, kind, actor, ts, payload, prev);
    this.store.insertLedgerEvent(seq, kind, actor, ts, payload, prev, evHash);
    this._prevHash = evHash;
    if (seq % this.ANCHOR_EVERY === 0) this._sealAnchor(seq, evHash);
    return { seq, kind, actor, ts, payload, prev_hash: prev, hash: evHash };
  }

  _sealAnchor(seq, chainHash) {
    const sig = crypto.createHmac("sha256", this._anchorKey)
      .update(seq + ":" + chainHash, "utf8").digest("hex");
    this.store.insertLedgerAnchor(seq, chainHash, sig);
  }

  verifyIntegrity() {
    const problems = [];
    let prev = "GENESIS";
    for (const ev of this.store.allLedgerEvents()) {
      const recomputed = this._computeHash(ev.seq, ev.kind, ev.actor, ev.ts, ev.payload, prev);
      if (recomputed !== ev.hash) problems.push("حدث #" + ev.seq + ": الهاش لا يطابق المحتوى (احتمال عبث)");
      // prev_hash للحدث الأول يجب أن يساوي GENESIS بالضبط — يكشف عبث ارتكاز البداية
      if (ev.prev_hash !== prev) problems.push("حدث #" + ev.seq + ": انقطاع في السلسلة");
      prev = ev.hash;
    }
    for (const anchor of this.store.allLedgerAnchors()) {
      const expect = crypto.createHmac("sha256", this._anchorKey)
        .update(anchor.seq + ":" + anchor.chain_hash, "utf8").digest("hex");
      if (expect !== anchor.signature) problems.push("نقطة ارتكاز #" + anchor.seq + ": التوقيع غير صالح");
    }
    return { ok: problems.length === 0, problems, events: this.store.ledgerCount() };
  }

  tail(limit = 12) {
    return this.store.ledgerTail(limit);
  }

  // عرض سجل التدقيق الخاص بمستخدم بعينه فقط — لا يكشف نشاط الآخرين
  tailForUser(actor, limit = 12) {
    return this.store.ledgerTailByActor(String(actor), limit);
  }

  /* KWAEN-4 (AG-009): حق المحو — أحداث المستخدم المحذوف كانت تحتفظ بمقتطفات محتواه
     (summary/text في approval.requested وسجلات الجدولة) ولمعرّفه في actor إلى الأبد.
     المنهج: تحوير actor + مسح حقول المحتوى في أحداثه ثم إعادة بناء السلسلة من أول
     حدث معدّل وإعادة ختم نقاط الارتكاز المتأثرة بالمفتاح نفسه — السلسلة تبقى
     صالحة لـverifyIntegrity والمحو موثّق بحدث purge صريح من المستدعي. */
  _scrubPayload(payload) {
    const SCRUB = new Set(["summary", "text", "title", "note", "content", "value", "name"]);
    const REDACTED = "[تم المحو — حذف الحساب]";
    if (!payload || typeof payload !== "object") return payload;
    const out = { ...payload };
    for (const k of Object.keys(out)) {
      if (SCRUB.has(k) && typeof out[k] === "string" && out[k]) out[k] = REDACTED;
      else if (k === "args" && out[k] && typeof out[k] === "object" && !Array.isArray(out[k])) {
        const args = { ...out[k] };
        for (const ak of Object.keys(args)) {
          if (SCRUB.has(ak) && typeof args[ak] === "string" && args[ak]) args[ak] = REDACTED;
        }
        out[k] = args;
      }
    }
    return out;
  }

  anonymizeUser(actor) {
    const uid = String(actor);
    const events = this.store.allLedgerEvents();
    const firstAffected = events.findIndex((e) => e.actor === uid);
    if (firstAffected === -1) return { rewritten: 0, first_seq: null };
    const firstSeq = events[firstAffected].seq;
    let rewritten = 0;
    let prev = "GENESIS";
    for (const ev of events) {
      if (ev.seq >= firstSeq) {
        if (ev.actor === uid) {
          ev.actor = "purged";
          ev.payload = this._scrubPayload(ev.payload);
          rewritten++;
        }
        ev.prev_hash = prev;
        ev.hash = this._computeHash(ev.seq, ev.kind, ev.actor, ev.ts, ev.payload, prev);
        this.store.updateLedgerEvent(ev.seq, ev.kind, ev.actor, ev.ts, ev.payload, ev.prev_hash, ev.hash);
      }
      prev = ev.hash;
    }
    // نقاط الارتكاز عند أو بعد أول تعديل: chain_hash تغيّر — تُعاد بختمها بالمفتاح نفسه
    for (const anchor of this.store.allLedgerAnchors()) {
      if (anchor.seq >= firstSeq) {
        const ev = events.find((e) => e.seq === anchor.seq);
        if (ev) this._sealAnchor(anchor.seq, ev.hash);
      }
    }
    this._prevHash = events.length ? events[events.length - 1].hash : "GENESIS";
    return { rewritten, first_seq: firstSeq };
  }
}

module.exports = { AuditLedger };
