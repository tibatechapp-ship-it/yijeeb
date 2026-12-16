"use strict";
/* ============================================================
   اختبارات M1.3 — خط أنابيب التفريغ المحلي (app/asr-local.js)
   ت1 التجزئة chunkPcm: دفعات ثابتة + مقبض ذيل + الشواذ
   ت2 التنزيل الكسول: كاش-أولًا، عدّاد بايتات صادق، سقف 90MB ينظف
   ت3 التفريغ الدفعي: تقدم رتيب إلى الكل، نص مُجمّع، ×realtime مقاس
   ت4 سقف الذاكرة 800MB: يوقف بجزئية النص ولا يرمي، مع ذروة موثقة
   ت5 الحواف: بلا نقل/بلا محرك/بلا ملفات/مدخل فارغ — رفض واضح لا وهم
   ت6 عتبات ADR-003 معلنة داخل النتيجة (withinAdr003) — لا قرار بالهواء
   ============================================================ */
const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const A = require("../../app/asr-local.js");

// نقل مزيف حتمي — كاش في الذاكرة مع عدّاد جلب شبكي
function fakeTransport(files, opts = {}) {
  const store = new Map(files || []);
  let networkFetches = 0;
  let clears = 0;
  return {
    async fetch(url) {
      if (store.has(url)) return { ok: true, cached: true, bytes: store.get(url).byteLength, buf: store.get(url) };
      if (opts.failUrls && opts.failUrls.includes(url)) return { ok: false, error: "HTTP 404" };
      networkFetches++;
      const buf = new Uint8Array(1024).buffer;
      store.set(url, buf);
      return { ok: true, cached: false, bytes: buf.byteLength, buf };
    },
    async stats() { return { ok: true, items: [...store.keys()].map((u) => ({ url: u, bytes: store.get(u).byteLength })), totalBytes: [...store.values()].reduce((s, b) => s + b.byteLength, 0) }; },
    async clear() { clears++; store.clear(); return { ok: true }; },
    _networkFetches: () => networkFetches,
    _clears: () => clears,
  };
}

// محرك مزيف حتمي — ينبّه كلمة لكل دفعة بترتيب ثابت
function fakeEngine(delay = 0) {
  let calls = 0;
  return {
    async transcribe(chunk, cfg) {
      if (delay) await new Promise((r) => setTimeout(r, delay));
      calls++;
      return { text: "كلمة" + calls + (cfg && cfg.language === "ar" ? "" : "") };
    },
    _calls: () => calls,
  };
}

// PCM مزيف — ثانية واحدة = 16000 عينة
const pcm = (sec) => new Float32Array(16000 * sec);

describe("ت1: التجزئة chunkPcm", () => {
  test("دفعات ثابتة الطول مع ذيل كامل الحفظ", () => {
    const x = pcm(65); // 65 ثانية = دفعتان كاملتان + ذيل 5 ثوانٍ
    const ch = A.chunkPcm(x, 16000, 30);
    assert.equal(ch.length, 3);
    assert.equal(ch[0].length, 480000);
    assert.equal(ch[1].length, 480000);
    assert.equal(ch[2].length, 5 * 16000);
    // مقابض فرعية تقرأ الأصل — مجموع الطول يحفظ الكل
    const total = ch.reduce((s, c) => s + c.length, 0);
    assert.equal(total, x.length);
  });
  test("الشواذ لا ترمي: فارغ/معدل فاسد/مدخل غريب", () => {
    assert.deepEqual(A.chunkPcm(new Float32Array(0), 16000, 30), []);
    assert.deepEqual(A.chunkPcm(null, 16000, 30), []);
    assert.deepEqual(A.chunkPcm("نص", 16000, 30), []);
    const one = A.chunkPcm(pcm(1), NaN, 30); // معدل فاسد → الدفعة الأصلية وحدها
    assert.equal(one.length, 1);
    assert.equal(one[0].length, 16000);
    assert.equal(A.chunkPcm(pcm(1), 0, 30).length, 1);
    assert.equal(A.chunkPcm(pcm(1), 16000, -1).length, 1);
    assert.equal(A.pcmSeconds(pcm(2), 16000), 2);
    assert.equal(A.pcmSeconds(null, 16000), 0);
    assert.equal(A.pcmSeconds(pcm(1), 0), 0);
  });
});

describe("ت2: التنزيل الكسول — كاش أولًا وسقف 90MB", () => {
  test("أول ensureModel يجلب شبكيًا، والثاني من الكاش بلا جلب جديد", async () => {
    const tr = fakeTransport();
    const p = A.createPipeline({ transport: tr, engine: fakeEngine() });
    const r1 = await p.ensureModel(["https://cdn.example/model.onnx"]);
    assert.equal(r1.ok, true);
    assert.equal(r1.cachedAll, false);
    assert.equal(r1.bytes, 1024);
    assert.equal(tr._networkFetches(), 1);
    const r2 = await p.ensureModel(["https://cdn.example/model.onnx"]);
    assert.equal(r2.ok, true);
    assert.equal(r2.cachedAll, true);
    assert.equal(tr._networkFetches(), 1); // صفر شبكة بعد أول تنزيل — بند M1.3 الحرفي
    const st = await p.stats();
    assert.equal(st.ok, true);
    assert.equal(st.totalBytes, 1024);
  });
  test("سقف التنزيل الأول: حزمة فوق 90MB ترفض وتُنظف من الكاش", async () => {
    const big = new Uint8Array(91 * 1024 * 1024).buffer;
    const tr = fakeTransport([["https://cdn.example/big.bin", big]]);
    const p = A.createPipeline({ transport: tr, engine: fakeEngine() });
    const r = await p.ensureModel(["https://cdn.example/big.bin"]);
    assert.equal(r.ok, false);
    assert.equal(r.reason, "dl-cap");
    assert.equal(tr._clears(), 1); // لا حزمة نصفية تبقى على الجهاز
  });
  test("فشل جزئي ينظف ما نزّلته ولا يُرجع نجاحًا", async () => {
    const tr = fakeTransport([], { failUrls: ["https://cdn.example/bad"] });
    const p = A.createPipeline({ transport: tr, engine: fakeEngine() });
    const r = await p.ensureModel(["https://cdn.example/good", "https://cdn.example/bad"]);
    assert.equal(r.ok, false);
    assert.equal(r.reason, "HTTP 404");
    assert.equal(tr._clears(), 1);
  });
  test("روابط غير http تُرفض قبل أي جلب", async () => {
    const tr = fakeTransport();
    const p = A.createPipeline({ transport: tr, engine: fakeEngine() });
    assert.equal((await p.ensureModel(["file:///etc/passwd"])).reason, "no-urls");
    assert.equal(tr._networkFetches(), 0);
    assert.equal((await p.ensureModel([])).reason, "no-urls");
    assert.equal((await p.ensureModel("not-an-array")).reason, "no-urls");
    assert.equal((await A.createPipeline({ engine: fakeEngine() }).ensureModel(["https://x/y"])).reason, "no-transport");
  });
});

describe("ت3: التفريغ الدفعي بمؤشر تقدم", () => {
  test("تقدم رتيب صاعد إلى الكل، ونص مُجمّع بترتيب الدفعات", async () => {
    const p = A.createPipeline({ transport: fakeTransport(), engine: fakeEngine(), now: (() => { let t = 1000; return () => (t += 10); })() });
    const seen = [];
    const r = await p.transcribe(pcm(75), { sampleRate: 16000, onProgress: (pr) => seen.push(pr) });
    assert.equal(r.ok, true);
    assert.equal(r.text, "كلمة1 كلمة2 كلمة3");
    assert.equal(r.meta.chunks, 3);
    assert.equal(seen.length, 3);
    for (let i = 0; i < 3; i++) {
      assert.equal(seen[i].phase, "transcribe");
      assert.equal(seen[i].done, i + 1);
      assert.equal(seen[i].total, 3);
    }
    // رتابة صارمة
    for (let i = 1; i < seen.length; i++) assert.ok(seen[i].done > seen[i - 1].done);
  });
  test("×realtime مقاس من الزمن المحقون — أرقام حتمية لا سراب", async () => {
    // زمن محقون: كل استدعاء لnow يزيد 30ms — t0 ثم النهاية = استدعاءان → wall=30ms
    // وصوت 60 ثانية (دفعتان) → rtf = 30/60000 = 0.0005
    let t = 0;
    const p = A.createPipeline({ transport: fakeTransport(), engine: fakeEngine(), now: () => (t += 30) });
    const r = await p.transcribe(pcm(60), { sampleRate: 16000 });
    assert.equal(r.meta.wallMs, 30);
    assert.equal(r.meta.audioSec, 60);
    assert.equal(r.meta.rtf, 0.001); // 0.0005 مقرب لثلاث منازل في meta (نصف لأعلى) — القياس موثق بالدقة المعلنة
    assert.equal(r.meta.rtLimit, A.RT_LIMIT);
    assert.equal(r.meta.withinAdr003, true);
  });
  test("تجاوز عتبة ×realtime يُعلَّم withinAdr003=false — القرار وفق ADR-003 لا الانطباع", async () => {
    let t = 0;
    // 200 ثانية صوت (7 دفعات)، كل دفعة تستهلك 75 ثانية زمن → rtf ≈ 375/200 = 1.875؟
    // لأخذ تجاوز صريح: كل دفعة 90 ثانية زمن مقابل 30 ثانية صوت → rtf = 3
    const p = A.createPipeline({ transport: fakeTransport(), engine: fakeEngine(), now: () => (t += 90000) });
    const r = await p.transcribe(pcm(30), { sampleRate: 16000 });
    assert.equal(r.meta.rtf, 3);
    assert.equal(r.meta.withinAdr003, false);
  });
});

describe("ت4: سقف الذاكرة 800MB — يوقف لا يرمي", () => {
  test("تجاوز السقف قبل دفعة يوقف بجزئية النص وأثره موثق", async () => {
    const MB = 1024 * 1024;
    let mem = 100 * MB;
    const p = A.createPipeline({
      transport: fakeTransport(),
      engine: fakeEngine(),
      memoryProbe: () => (mem += 500 * MB), // الدفعة الثانية تتخطى السقف
    });
    const r = await p.transcribe(pcm(60), { sampleRate: 16000 });
    assert.equal(r.ok, false);
    assert.equal(r.reason, "memory-cap");
    assert.equal(r.text, "كلمة1"); // ما سبق التوقف محفوظ لا مُرمى
    assert.equal(r.meta.aborted, true);
    assert.ok(r.meta.memPeakBytes > A.MEM_CAP_MB * MB);
    assert.equal(r.meta.memCapBytes, A.MEM_CAP_MB * MB);
  });
  test("مسبار بلا قيمة (غير مدعوم) لا يوقف — السقف حين يقيس فقط", async () => {
    const p = A.createPipeline({ transport: fakeTransport(), engine: fakeEngine(), memoryProbe: () => null });
    const r = await p.transcribe(pcm(30), { sampleRate: 16000 });
    assert.equal(r.ok, true);
    assert.equal(r.meta.memPeakBytes, null);
    assert.equal(r.meta.withinAdr003, true);
  });
  test("خطأ المحرك يوقف بلا رمي وبسبب موثق", async () => {
    const p = A.createPipeline({
      transport: fakeTransport(),
      engine: { async transcribe() { throw new Error("wasm-crash"); } },
    });
    const r = await p.transcribe(pcm(30), { sampleRate: 16000 });
    assert.equal(r.ok, false);
    assert.equal(r.reason, "engine-error:wasm-crash");
    assert.equal(r.meta.aborted, true);
  });
});

describe("ت5: الحواف — رفض واضح لا وهم", () => {
  test("بلا محرك/بلا دفعات/مدخل فارغ", async () => {
    const p1 = A.createPipeline({ transport: fakeTransport() });
    assert.equal((await p1.transcribe(pcm(1), {})).reason, "no-engine");
    const p2 = A.createPipeline({ transport: fakeTransport(), engine: fakeEngine() });
    assert.equal((await p2.transcribe(new Float32Array(0), {})).reason, "empty");
    assert.equal((await p2.transcribe(null, {})).reason, "empty");
    const p3 = A.createPipeline({ engine: fakeEngine() });
    assert.equal((await p3.stats()).reason, "no-transport");
    assert.equal((await p3.clear()).reason, "no-transport");
  });
  test("المعدل الافتراضي 16kHz واللغة الافتراضية عربي — وفق ADR-003", async () => {
    let seenCfg = null;
    const p = A.createPipeline({ transport: fakeTransport(), engine: { async transcribe(c, cfg) { seenCfg = cfg; return "ن"; } } });
    await p.transcribe(pcm(1), {});
    assert.equal(seenCfg.sampleRate, A.SAMPLE_RATE);
    assert.equal(seenCfg.language, "ar");
  });
  test("نقل SW الواجهة يرفض بلا controller — لا تعليق ولا وعد معلق", async () => {
    // بيئة بلا navigator — swTransport(null) يرجع null بلا رمي
    assert.equal(A.swTransport(null), null);
  });
});

describe("ت6: الثوابت العامة = عتبات ADR-003 حرفيًا", () => {
  test("القيم المصدرة تطابق العتبات الموقعة", () => {
    assert.equal(A.MEM_CAP_MB, 800);
    assert.equal(A.DL_CAP_MB, 90);
    assert.equal(A.RT_LIMIT, 2.5);
    assert.equal(A.SAMPLE_RATE, 16000);
    assert.equal(A.CHUNK_SEC, 30);
  });
});
