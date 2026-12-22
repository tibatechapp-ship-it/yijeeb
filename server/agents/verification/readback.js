"use strict";
/* ============================================================
   القراءة العكسية المستقلة في المحرك (StoreReadback) — W5.4 (AG-003 الجوهر)
   ------------------------------------------------------------
   المشكلة (AG-003): مُنتِج الدليل هو المنفذ نفسه — probe الأداة يقرأ المخزن،
   لكن كود الأداة نفسه هو من يكتب نتيجة القراءة؛ أداة مخترقة أو خاطئة
   تستطيع إعلان {found:true} دون أي قراءة فعلية، والمدقق (IndependentVerifier)
   يحكم على شكل الدليل لا صحته — فالادعاء يمر «موثقًا» بلا إثبات.
   العلاج هنا: المحرك يعيد فحص كل ادعاء مُعنوَن (resource+id) بمسار منفصل
   حصرًا — قراءة مباشرة من المخزن الدائم (AgentStore) بمعرف ومالك يشتقهما
   المحرك من الإجراء المعلن لا من الأداة (المالك لا يُؤخذ من حمولة الأداة
   أصلًا حتى لا توجه الأداة الفحص نحو صف تعرفه موجود).
   القواعد:
   - التعارض يقلب الدليل فشلًا مغلقًا (found/match=false) فيرفض المدقق النتيجة كاملة.
   - نوع المورد المعلن خارج المجموعة المغلقة = ادعاء لا يمكن إثباته ⇒ تعارض (درس YJ4-001).
   - الأدلة بلا عنوان (وصفية/قديمة) تبقى كما هي — لا انكسار خلفي.
   - الإيصالات (receipt) تُختم ببصمة يحددها المحرك (engine_digest) عبر
     fingerprint(result.data) — أي بصمة يزوّرها الأداة تُستبدل، فتتحول
     من إيصال توحيدي للقراءة إلى ادعاء قابل للتحقق لاحقًا في السجل.
   ============================================================ */

/* مجموعة مغلقة: مورد → قارئ مباشر من المخزن الدائم (id, owner) — إضافة مورد جديد تعني تحديث هنا والاختبار معًا */
const KNOWN_READBACK_RESOURCES = Object.freeze({
  kb: (store, id, owner) => store.getKb(id, owner),
  memory: (store, id, owner) => store.getMemory(id, owner),
  reminder: (store, id, owner) => store.getReminder(id, owner),
  notification: (store, id, owner) => store.getNotification(id, owner),
  archive: (store, id, owner) => store.getArchive(id, owner),
  doc: (store, id, owner) => store.getDoc(id, owner),
  export: (store, id, owner) => store.getExport(id, owner),
  draft: (store, id, owner) => store.getDraft(id, owner),
  task: (store, id, owner) => store.getTask(id, owner),
  schedule: (store, id, owner) => store.getSchedule(id, owner),
});

class StoreReadback {
  constructor({ store }) {
    if (!store) throw new TypeError("StoreReadback يتطلب مخزنًا دائمًا");
    this.store = store;
  }

  /* مالك الادعاء يشتقه المحرك من الإجراء المعلن حصرًا — الأداة لا تختاره.
     الإشعار المتبادل وحده يُقرأ من مخزن المستلم (to_user_id من args الإجراء)،
     وبقية الموارد من مخزن المُنفِّذ نفسه (فلتر المالك في SQL داخل المخزن). */
  _ownerFor(resource, action, actorId) {
    if (resource === "notification") {
      const to = action && action.args && action.args.to_user_id;
      if (typeof to === "string" && to.trim()) return to.trim();
    }
    return String(actorId);
  }

  /* فحص ادعاء واحد — يعيد null إن كان الدليل بلا عنوان (يبقى كما هو بلا فحص) */
  crossCheck(art, action, actorId) {
    if (!art || typeof art !== "object" || typeof art.kind !== "string") return null;
    if (art.kind !== "readback" && art.kind !== "document_identity") return null;
    const p = (art.payload && typeof art.payload === "object") ? art.payload : {};
    const claimsTrue = art.kind === "readback" ? p.found === true : p.match === true;
    if (!claimsTrue) return null; // الادعاء السلبي يحكمه المدقق كما هو
    if (typeof p.resource !== "string") return null; // بلا عنوان — توافق خلفي كامل
    if (typeof p.id !== "string" || !p.id.trim()) return null;
    const resource = p.resource;
    if (!Object.prototype.hasOwnProperty.call(KNOWN_READBACK_RESOURCES, resource)) {
      return { contradict: true, reason: "نوع مورد غير معروف في القراءة العكسية («" + resource.slice(0, 40) + "») — ادعاء لا يمكن إثباته مستقلًا فمرفوض" };
    }
    const owner = this._ownerFor(resource, action, actorId);
    let row = null;
    try {
      row = KNOWN_READBACK_RESOURCES[resource](this.store, p.id, owner);
    } catch {
      return { contradict: true, reason: "فشل القراءة العكسية المستقلة من المخزن الدائم — الدليل مرفوض (فشل مغلق)" };
    }
    if (!row) {
      return { contradict: true, reason: "القراءة العكسية المستقلة (من المخزن لا من كود الأداة) تعارض الادعاء: «" + resource + "» بالمعرف المعلن غير موجود للمالك في المخزن الدائم" };
    }
    return { contradict: false, reason: "القراءة العكسية المستقلة تؤكد الادعاء من المخزن الدائم" };
  }

  /* فحص مصفوفة الأدلة كاملة — يقلب المتعارض فشلًا مغلقًا ويعلن العدّ للتدقيق */
  crossCheckEvidence(evidence, action, actorId) {
    let checked = 0;
    let contradicted = 0;
    const out = [];
    for (const art of evidence || []) {
      const v = this.crossCheck(art, action, actorId);
      if (v === null) { out.push(art); continue; }
      checked++;
      if (v.contradict) {
        contradicted++;
        const base = (art.payload && typeof art.payload === "object") ? art.payload : {};
        out.push({
          kind: art.kind,
          description: "[تعارض مستقل] " + v.reason,
          payload: { ...(art.kind === "readback" ? { found: false } : { match: false }), cross_check: { ok: false, via: "engine_store" }, resource: base.resource || null, id: base.id || null },
        });
      } else {
        out.push({
          ...art,
          payload: { ...(art.payload || {}), cross_check: { ok: true, via: "engine_store" } },
        });
      }
    }
    return { evidence: out, checked, contradicted };
  }
}

module.exports = { StoreReadback, KNOWN_READBACK_RESOURCES };
