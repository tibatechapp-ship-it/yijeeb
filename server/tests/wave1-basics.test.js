"use strict";
/* ============================================================
   W4-م4/م5 — عقد أساسيات الموجة الأولى والمساعد العربي المتدرج.
   كل الميزات هنا داخل الحاوية المشفرة {k} (فئة 1 في ADR-013: عمياء
   100%) — محادثة ذاتية، مؤقت لكل محادثة، عرض مرة واحدة، تثبيت،
   استطلاع أصيل، جدولة محلية — والمساعد بموافقة صريحة إلزامية.
   ============================================================ */
const test = require("node:test");
const assert = require("node:assert/strict");
const Basics = require("../../app/chat-basics.js");
const AI = require("../../app/ai-assist.js");
const TabLock = require("../../app/tab-lock.js");

test("المحادثة الذاتية والمؤقت والتثبيت ترفض المدخلات المشوهة وفخاخ النموذج الأولي", () => {
  assert.equal(Basics.isSelfChat("u1", "u1"), true);
  assert.equal(Basics.isSelfChat("u1", "u2"), false);
  assert.equal(Basics.isSelfChat("undefined", "undefined"), false, "سلسلة 'undefined' ليست معرفًا");
  assert.equal(Basics.chatTimerEnv(86400, "u1").o.ttl, 86400);
  assert.equal(Basics.chatTimerEnv(999, "u1"), null, "قيمة خارج السلم المرفوض ترفض");
  assert.equal(Basics.effectiveTtl(undefined, 3600), 3600);
  assert.equal(Basics.isPinEnv({ k: "pin", o: Object.create({ id: "m1", p: true }) }), null);
  assert.equal(Basics.pinEnv({ toString: null }, true), null);
  assert.equal(Basics.pinEnv("m1", true).k, "pin");
});

test("عرض مرة واحدة: فتح وحيد ولا إعادة توجيه له أبدًا", () => {
  const vo = Basics.viewOnceEnv("m-vo-1", "text", "سري");
  assert.equal(vo.k, "vo");
  assert.equal(Basics.forwardPayload(vo), null, "إعادة توجيه view-once ممنوعة");

  const first = Basics.consumeViewOnce(null, "m-vo-1");
  assert.equal(first.allowed, true);
  const second = Basics.consumeViewOnce(first.map, "m-vo-1");
  assert.equal(second.allowed, false, "الفتح الثاني يُرفض");
  const third = Basics.consumeViewOnce(second.map, "m-vo-1");
  assert.equal(third.allowed, false, "الفخ الوراثي لا يعيد الفتح");
});

test("W5-ب: مولدات التحقق للرندر ترفض المشوه وتقبل الصحيح (poll/vo/vote)", () => {
  // استطلاع: الشكل الصحيح يمر وكل تشوه يُرفض قبل مسار العرض (درس RV-ع3)
  const poll = Basics.pollEnv("p1", "متى اللقاء؟", ["الخميس", "الجمعة"], false);
  assert.equal(Basics.isPollEnv(poll), true);
  assert.equal(Basics.isPollEnv({ k: "poll", o: { pid: "p", q: "س", opts: ["واحد"] } }), false, "خيار واحد يُرفض");
  assert.equal(Basics.isPollEnv({ k: "poll", o: Object.create({ pid: "p", q: "س", opts: ["أ", "ب"] }) }), false, "فخ النموذج الأولي يُرفض");
  assert.equal(Basics.isPollEnv({ k: "poll", o: { pid: "p", q: "س", opts: ["أ", 42] } }), false, "خيار غير نصي يُرفض");
  assert.equal(Basics.isPollEnv({ k: "poll", o: { pid: "", q: "س", opts: ["أ", "ب"] } }), false, "pid فارغ يُرفض");
  // عرض مرة واحدة: النوعان المعروفان حصرًا والحمولة إلزامية
  assert.equal(Basics.isVoEnv(Basics.viewOnceEnv("m-vo-9", "text", "سري")), true);
  assert.equal(Basics.isVoEnv({ k: "vo", o: { id: "m", ty: "video", v: "x" } }), false, "نوع غير معروف يُرفض");
  assert.equal(Basics.isVoEnv({ k: "vo", o: { id: "m", ty: "text" } }), false, "بلا حمولة يُرفض");
  assert.equal(Basics.isVoEnv({ k: "vo", o: { id: "m", ty: "media", v: "" } }), false, "حمولة فارغة تُرفض");
  // تصويت: فهرس داخل سلم الخيارات حصرًا
  assert.equal(Basics.isVoteEnv(Basics.voteEnv("p1", [0, 2])), true);
  assert.equal(Basics.isVoteEnv({ k: "vote", o: { pid: "p1", idx: [0, 8] } }), false, "فهرس خارج السلم يُرفض");
  assert.equal(Basics.isVoteEnv({ k: "vote", o: { pid: "p1", idx: "0" } }), false, "نص بدل مصفوفة يُرفض");
  assert.equal(Basics.isVoteEnv({ k: "vote", o: { pid: "p1", idx: [] } }), false, "مصفوفة فارغة تُرفض");
});

test("الاستطلاع الأصيل يجمع بلا تلوث نموذج أولي", () => {
  const poll = Basics.pollEnv("p1", "متى اللقاء؟", ["الخميس", "الجمعة", "السبت"], false);
  assert.equal(poll.o.opts.length, 3);
  assert.equal(Basics.voteEnv("p1", [0, 99]), null, "فهرس خارج النطاق يرفض الورقة كلها");
  assert.equal(Basics.pollEnv("p1", "سؤال", ["واحد"], false), null, "خيار واحد لا استطلاع");

  const votes = Object.create(null);
  votes["u1"] = [0];
  votes["u2"] = [1];
  votes["u3"] = [1, 2]; // أحادي الاختيار: يحتسب الأول فقط
  const res = Basics.tallyPoll(poll, votes);
  assert.deepEqual(res.totals, [1, 2, 0]);
  assert.equal(res.voters, 3);
});

test("طابور الجدولة المحلية يبقي sendAt على الجهاز ويصفي المستحقات بنظافة", () => {
  const list = Basics.createLocalScheduleItem([], {
    id: "s1",
    convId: "c1",
    text: "تذكير صباحي",
    sendAt: 2000,
    nowMs: 1000,
  });
  assert.equal(list.length, 1);
  assert.equal(Basics.createLocalScheduleItem(list, { id: "s2", convId: "c1", text: "خطأ", sendAt: 900, nowMs: 1000 }), null,
    "المضبوب بالماضي يرفض");
  const split = Basics.getDueSchedules(list, 2500);
  assert.equal(split.due.length, 1);
  assert.equal(split.remaining.length, 0);
  assert.equal(Basics.getDueSchedules("not-array", 0).due.length, 0);
});

test("إعادة التوجيه تجرد الأصل وتمر الملفوفات المشفرة بنظافة", () => {
  const fwd = Basics.forwardPayload({ text: "نص عادي" });
  assert.equal(fwd.k, "fwd");
  assert.ok(!("sender" in fwd.o) && !("ts" in fwd.o), "بلا هوية مصدر ولا زمن أصلي");
  const stickerFwd = Basics.forwardPayload({ k: "sticker", s: { t: "هاي" } });
  assert.equal(stickerFwd.k, "sticker");
  assert.equal(Basics.forwardPayload({ k: "poll", o: { pid: "p" } }), null, "غير مدعوم يرفض");
});

test("tab-lock: نطاق آمن ونقّاط تعمل في Node بلا Web Locks بلا استثناء", async () => {
  assert.equal(TabLock.safeScope("c-123"), "yij-ratchet:c-123");
  assert.equal(TabLock.safeScope(""), null);
  assert.equal(TabLock.safeScope("bad;drop"), null, "حروف غريبة ترفض");
  assert.equal(TabLock.safeScope("x".repeat(97)), null);
  let ran = false;
  const out = await TabLock.withConversationLock("c-123", async () => { ran = true; return 7; });
  assert.equal(out, 7);
  assert.equal(ran, true, "fallback Node ينفذ مباشرة");
  assert.equal(await TabLock.withConversationLock("c-123", "not-fn"), null);
  assert.equal(typeof TabLock.onRemoteChange("not-fn"), "function", "إلغاء الاشتراك آمن");
});

test("المساعد: ردود المستوى 0 محلية فورية والموافقة الصريحة إلزامية", async () => {
  const local = AI.suggestLocalReplies("وين الطلب ياعم تأخر علي!");
  assert.equal(local.tier, 0);
  assert.equal(local.intent, "order_ask");
  assert.ok(local.suggestions.length >= 2);

  assert.equal(AI.validateSelfHostedEndpoint("http://public.example.com"), null, "http عام يرفض");
  assert.equal(AI.validateSelfHostedEndpoint("http://127.0.0.1:11434"), "http://127.0.0.1:11434");
  assert.equal(AI.validateSelfHostedEndpoint("https://ollama.mydomain.sa"), "https://ollama.mydomain.sa");
  assert.equal(AI.validateSelfHostedEndpoint("javascript:alert(1)"), null);
  assert.equal(AI.validateSelfHostedEndpoint(42), null);

  const denied = await AI.draftWithSelfHostedOllama({
    userConsent: false,
    endpoint: "http://127.0.0.1:11434",
    text: "مرحباً",
  });
  assert.equal(denied.ok, false, "بلا موافقة صريحة لا قراءة إطلاقًا");
  const denied2 = await AI.draftWithSelfHostedOllama({ userConsent: true, endpoint: "not-a-url", text: "مرحباً" });
  assert.equal(denied2.ok, false);

  const cap = AI.detectOnDeviceCapability();
  assert.equal(cap.tier0Ready, true, "المستوى 0 جاهز على كل جهاز");
});
