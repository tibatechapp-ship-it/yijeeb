// Yijeeb M1.3 — خط أنابيب التفريغ الصوتي المحلي (ن8) — وحدة نقية بلا أي نداء شبكة ذاتي
// ADR-003 هو المرجع الوحيد لحالة ن8: بروتوكول القياس وعتباته (≤2.5×realtime،
// ≤800MB ذروة ذاكرة، ≤90MB تنزيل أول) سارية قبل أي تكامل إنتاجي — هذه الوحدة
// البنية القابلة للقياس، وصفحة harness المستقلة (tools/asr-harness.html) هي أداة
// القياس على الجهاز المرجعي، ولا حزمة نموذج تدخل المستودع أو العميل قبل اجتياز العتبات.
//
// المعمارية: المحرك يعمل داخل Service Worker (بيئة ADR-003 المعلنة) — الصفحة ترسل
// بايتات الصوت وتستلم نصًا وتقدمًا، والنموذج يُجلب كسولًا بكاش مخصص منفصل
// (yijeeb-asr-v1) فبقي كاش الأصول ومحتوى الرسائل لا يلمسهما هذا المسار أبدًا.
// الحقن الكامل (transport/engine/memoryProbe/now) يجعل الوحدة قابلة للاختبار
// الحتمي في Node بلا شبكة وبلا متصفح — واللصق اليدوي وYijAsr الخارجي يبقيان
// المسارين الرسميين كما هما (بقاء YijAsr واللصق اليدوي — بند M1.3 حرفيًا).
// تصدير مزدوج: window في المتصفح، module.exports في Node (للاختبارات).
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijAsrLocal = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  "use strict";

  // عتبات ADR-003 المعلنة سلفًا — لا قرار لاحق بالهواء
  const MEM_CAP_MB = 800;    // ذروة الذاكرة المسموحة على الجهاز المرجعي
  const DL_CAP_MB = 90;      // سقف التنزيل الأول (tiny int8 ≈ 40–75MB)
  const RT_LIMIT = 2.5;      // زمن الجدار الأقصى ×realtime
  const SAMPLE_RATE = 16000; // المعدل الذي تعمل به عائلة whisper بعد فك الترميز
  const CHUNK_SEC = 30;      // الدفع: كل دفعة 30 ثانية بمؤشر تقدم حي

  // تجزئة PCM إلى دفعات ثابتة الطول — دالة نقية قابلة للاختبار مباشرة
  function chunkPcm(f32, sampleRate, chunkSec) {
    if (!(f32 instanceof Float32Array) || !f32.length) return [];
    const sr = Number(sampleRate);
    const sec = Number(chunkSec);
    if (!Number.isFinite(sr) || sr <= 0 || !Number.isFinite(sec) || sec <= 0) return [f32];
    const size = Math.max(1, Math.floor(sr * sec));
    const out = [];
    for (let i = 0; i < f32.length; i += size) out.push(f32.subarray(i, Math.min(i + size, f32.length)));
    return out;
  }

  // مدة الصوت بالثواني من طول PCM ومعدله — لقياس ×realtime
  function pcmSeconds(f32, sampleRate) {
    if (!(f32 instanceof Float32Array)) return 0;
    const sr = Number(sampleRate);
    if (!Number.isFinite(sr) || sr <= 0) return 0;
    return f32.length / sr;
  }

  // واجهة النقل فوق Service Worker — الكاش المخصص في sw.js (asr-fetch/asr-stats/asr-clear)
  // تُرجع null إن لم تتوفر بيئة SW — فتعود الوحدة لرفض واضح بدل الوهم.
  function swTransport(serviceWorker) {
    if (!serviceWorker) return null;
    let seq = 0;
    const pending = new Map();
    function wire() {
      // controller قد يكون null قبل السيطرة على الصفحة — .active بعد ready بديل موثوق
      return serviceWorker.controller || null;
    }
    serviceWorker.addEventListener("message", (e) => {
      const d = e.data || {};
      if (!d || typeof d.id === "undefined" || !pending.has(d.id)) return;
      const { resolve, timer } = pending.get(d.id);
      clearTimeout(timer);
      pending.delete(d.id);
      resolve(d);
    });
    function call(msg, timeoutMs) {
      return new Promise((resolve) => {
        const ctrl = wire();
        if (!ctrl || typeof ctrl.postMessage !== "function") {
          resolve({ ok: false, error: "no-sw" });
          return;
        }
        const id = ++seq;
        const ch = new MessageChannel();
        const timer = setTimeout(() => {
          pending.delete(id);
          resolve({ ok: false, error: "timeout" });
        }, timeoutMs || 300000); // 5 دقائق — نموذج tiny على شبكة بطيئة
        pending.set(id, { resolve, timer });
        ch.port1.onmessage = (ev) => {
          const p = pending.get(id);
          if (!p) return;
          clearTimeout(p.timer);
          pending.delete(id);
          p.resolve(ev.data || { ok: false, error: "bad-reply" });
        };
        try {
          ctrl.postMessage({ id, ...msg }, [ch.port2]);
        } catch (err) {
          clearTimeout(timer);
          pending.delete(id);
          resolve({ ok: false, error: String((err && err.message) || err) });
        }
      });
    }
    return {
      fetch(url) { return call({ t: "asr-fetch", url }); },
      stats() { return call({ t: "asr-stats" }); },
      clear() { return call({ t: "asr-clear" }, 30000); },
    };
  }

  // مصنع الخط — كل الحواسيب محقونة: النقل، المحرك، مسبار الذاكرة، مصدر الزمن
  function createPipeline(opts) {
    const o = opts || {};
    const transport = o.transport || null;
    const engine = o.engine || null;
    const memoryProbe = typeof o.memoryProbe === "function" ? o.memoryProbe : (() => null);
    const now = typeof o.now === "function" ? o.now : (() => Date.now());

    // التنزيل الكسول — يُستدعى فقط بعد موافقة صريحة من المستخدم (موافقة صريحة — ADR-003)
    // يُرجع عتبات القرار داخل النتيجة حتى يقرر المستدعي وفق ADR لا وفق انطباع
    async function ensureModel(urls) {
      if (!transport || typeof transport.fetch !== "function") return { ok: false, reason: "no-transport" };
      const list = Array.isArray(urls) ? urls.filter((u) => typeof u === "string" && /^https?:\/\//.test(u)) : [];
      if (!list.length) return { ok: false, reason: "no-urls" };
      const t0 = now();
      let bytes = 0;
      let cachedAll = true;
      const files = [];
      for (const url of list) {
        const r = await transport.fetch(url);
        if (!r || r.ok !== true) {
          // فشل جزئي: ننظف ما نزّلناه — لا حزمة نصفية تبقى على الجهاز
          await transport.clear().catch(() => {});
          return { ok: false, reason: (r && r.error) || "fetch-failed", url, files, ms: now() - t0 };
        }
        bytes += r.bytes || 0;
        if (!r.cached) cachedAll = false;
        files.push({ url, bytes: r.bytes || 0, cached: !!r.cached });
        if (bytes > DL_CAP_MB * 1024 * 1024) {
          // سقف التنزيل الأول (ADR-003) — الحزمة أكبر من العتبة تُرفض وتُنظف
          await transport.clear().catch(() => {});
          return { ok: false, reason: "dl-cap", bytes, files, ms: now() - t0 };
        }
      }
      return { ok: true, bytes, cachedAll, files, ms: now() - t0, dlCapBytes: DL_CAP_MB * 1024 * 1024 };
    }

    // التفريغ الدفعي — دفعات 30 ثانية بمؤشر تقدم، وسقف ذاكرة يوقف لا يرمي
    async function transcribe(pcm, opts2) {
      const cfg = opts2 || {};
      const sampleRate = Number(cfg.sampleRate) > 0 ? Number(cfg.sampleRate) : SAMPLE_RATE;
      const language = typeof cfg.language === "string" && cfg.language ? cfg.language : "ar";
      const onProgress = typeof cfg.onProgress === "function" ? cfg.onProgress : null;
      if (!engine || typeof engine.transcribe !== "function") {
        return { ok: false, reason: "no-engine", text: "", meta: {} };
      }
      const chunks = chunkPcm(pcm, sampleRate, CHUNK_SEC);
      if (!chunks.length) return { ok: false, reason: "empty", text: "", meta: {} };
      const audioSec = pcmSeconds(pcm, sampleRate);
      const t0 = now();
      const parts = [];
      let memPeak = null; // بلا مسبار قيَم = بلا ذروة موثقة — الصفر ليس ذروة
      let aborted = null;
      for (let i = 0; i < chunks.length; i++) {
        // مسبار الذاكرة قبل كل دفعة — تجاوز السقف يوقف الهجوم لا يرمي الجهاز
        const mem = memoryProbe();
        if (Number.isFinite(mem)) {
          if (memPeak == null || mem > memPeak) memPeak = mem;
          if (mem > MEM_CAP_MB * 1024 * 1024) { aborted = "memory-cap"; break; }
        }
        try {
          const r = await engine.transcribe(chunks[i], { sampleRate, language });
          const txt = typeof r === "string" ? r : (r && typeof r.text === "string" ? r.text : "");
          if (txt && txt.trim()) parts.push(txt.trim());
        } catch (err) {
          aborted = "engine-error:" + String((err && err.message) || err);
          break;
        }
        if (onProgress) {
          try { onProgress({ phase: "transcribe", done: i + 1, total: chunks.length }); } catch { /* مؤشر لا يوقف */ }
        }
      }
      const wallMs = now() - t0;
      const text = parts.join(" ").trim();
      const rtf = audioSec > 0 && wallMs > 0 ? wallMs / (audioSec * 1000) : 0;
      return {
        ok: !aborted,
        reason: aborted || null,
        text,
        meta: {
          chunks: chunks.length,
          audioSec: Math.round(audioSec * 1000) / 1000,
          wallMs: Math.round(wallMs),
          rtf: Math.round(rtf * 1000) / 1000,
          rtLimit: RT_LIMIT,
          memPeakBytes: Number.isFinite(memPeak) ? memPeak : null,
          memCapBytes: MEM_CAP_MB * 1024 * 1024,
          aborted: !!aborted,
          withinAdr003: !aborted && rtf <= RT_LIMIT,
        },
      };
    }

    async function stats() {
      if (!transport || typeof transport.stats !== "function") return { ok: false, reason: "no-transport" };
      return transport.stats();
    }

    async function clear() {
      if (!transport || typeof transport.clear !== "function") return { ok: false, reason: "no-transport" };
      return transport.clear();
    }

    return { ensureModel, transcribe, stats, clear };
  }

  return {
    MEM_CAP_MB, DL_CAP_MB, RT_LIMIT, SAMPLE_RATE, CHUNK_SEC,
    chunkPcm, pcmSeconds, swTransport, createPipeline,
  };
});
