// ============================================================
// Yijeeb Chat-Basics — أساسيات الموجة الأولى داخل الحاوية المشفرة {k} — W4-م4
// (محادثة ذاتية، مؤقت اختفاء لكل محادثة، عرض مرة واحدة، تثبيت،
// استطلاع أصيل، إعادة توجيه مجردة، جدولة محلية صفر ميتاداتا خادمية)
// تلتزم عقد المستودع: بلا DOM، بلا نموذج أولي (hasOwn + Object.create(null))،
// ورفض آمن لفخاخ fast-check. كل الحالات تبقى داخل النص المشفر.
// تصدير مزدوج: window.YijChatBasics في المتصفح، module.exports في Node.
// ============================================================
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijChatBasics = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  "use strict";

  const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

  const VALID_TTL_SEC = [0, 300, 3600, 86400, 604800, 2592000]; // إيقاف، 5د، ساعة، يوم، أسبوع، شهر
  const MAX_ID = 64;
  const MAX_TEXT = 200;
  const MAX_OPTIONS = 8;
  const MAX_OPTION_LEN = 80;
  const MAX_SCHEDULES = 100;

  function cleanStr(val, maxLen) {
    if (typeof val !== "string") return "";
    const t = val.trim();
    return t ? t.slice(0, maxLen) : "";
  }

  function validId(val) {
    const s = cleanStr(val, MAX_ID);
    return s && s !== "undefined" && s !== "null" ? s : null;
  }

  // 1) المحادثة الذاتية (الرسائل المحفوظة) — DM مع الذات حصرًا
  function isSelfChat(myId, peerId) {
    const a = validId(myId);
    const b = validId(peerId);
    return !!(a && b && a === b);
  }

  // 2) مؤقت اختفاء لكل محادثة (ضبط افتراضي مشفر — لا حقل خادمي جديد)
  function chatTimerEnv(ttlSec, setBy) {
    if (typeof ttlSec !== "number" || !Number.isFinite(ttlSec)) return null;
    const rounded = Math.floor(ttlSec);
    if (VALID_TTL_SEC.indexOf(rounded) < 0) return null;
    const by = validId(setBy);
    if (!by) return null;
    return { k: "timer", o: { ttl: rounded, by } };
  }

  function effectiveTtl(explicitMsgTtl, chatDefaultTtl) {
    if (typeof explicitMsgTtl === "number" && VALID_TTL_SEC.indexOf(explicitMsgTtl) >= 0) {
      return explicitMsgTtl;
    }
    if (typeof chatDefaultTtl === "number" && VALID_TTL_SEC.indexOf(chatDefaultTtl) >= 0) {
      return chatDefaultTtl;
    }
    return 0;
  }

  // 3) عرض مرة واحدة — ADR-013: أفضل جهد في الويب + FLAG_SECURE في أندرويد
  function viewOnceEnv(id, kind, textOrMediaId) {
    const mid = validId(id);
    if (!mid) return null;
    if (kind !== "text" && kind !== "media") return null;
    const payload = kind === "text" ? cleanStr(textOrMediaId, MAX_TEXT * 5) : validId(textOrMediaId);
    if (!payload) return null;
    return { k: "vo", o: { id: mid, ty: kind, v: payload } };
  }

  function consumeViewOnce(consumedSet, id) {
    const mid = validId(id);
    const map = Object.assign(Object.create(null), consumedSet && typeof consumedSet === "object" && !Array.isArray(consumedSet) ? consumedSet : null);
    if (!mid) return { allowed: false, map };
    if (hasOwn(map, mid) && map[mid] === true) {
      return { allowed: false, map };
    }
    map[mid] = true;
    return { allowed: true, map };
  }

  // 4) تثبيت رسالة داخل المحادثة (تبديل/إلغاء) — مرجع مشفر بلا حقل خادمي
  function pinEnv(msgId, pinned) {
    const mid = validId(msgId);
    if (!mid || typeof pinned !== "boolean") return null;
    return { k: "pin", o: { id: mid, p: pinned } };
  }

  function isPinEnv(env) {
    if (!env || typeof env !== "object" || Array.isArray(env)) return null;
    if (!hasOwn(env, "k") || env.k !== "pin" || !hasOwn(env, "o")) return null;
    const o = env.o;
    if (!o || typeof o !== "object" || Array.isArray(o)) return null;
    if (!hasOwn(o, "id") || !hasOwn(o, "p")) return null;
    return pinEnv(o.id, o.p);
  }

  // 5) استطلاع أصيل مشفر — الأصوات تُجمع على الأجهزة محليًا
  function pollEnv(pollId, question, options, multi) {
    const pid = validId(pollId);
    const q = cleanStr(question, MAX_TEXT);
    if (!pid || !q || !Array.isArray(options)) return null;

    const cleanOpts = [];
    for (let i = 0; i < options.length && cleanOpts.length < MAX_OPTIONS; i++) {
      const item = cleanStr(options[i], MAX_OPTION_LEN);
      if (item && cleanOpts.indexOf(item) < 0) cleanOpts.push(item);
    }
    if (cleanOpts.length < 2) return null;

    return {
      k: "poll",
      o: { pid, q, opts: cleanOpts, multi: multi === true },
    };
  }

  function voteEnv(pollId, optionIndexes) {
    const pid = validId(pollId);
    if (!pid || !Array.isArray(optionIndexes)) return null;
    const seen = Object.create(null);
    const idxs = [];
    for (let i = 0; i < optionIndexes.length; i++) {
      const n = optionIndexes[i];
      if (typeof n !== "number" || !Number.isInteger(n) || n < 0 || n >= MAX_OPTIONS) return null;
      const key = String(n);
      if (!hasOwn(seen, key)) {
        seen[key] = true;
        idxs.push(n);
      }
    }
    return { k: "vote", o: { pid, idx: idxs } };
  }

  function tallyPoll(poll, votesByUser) {
    if (!poll || poll.k !== "poll" || !poll.o || !Array.isArray(poll.o.opts)) return null;
    const count = poll.o.opts.length;
    const totals = new Array(count).fill(0);
    let voters = 0;

    if (votesByUser && typeof votesByUser === "object" && !Array.isArray(votesByUser)) {
      const keys = Object.keys(votesByUser);
      for (let i = 0; i < keys.length; i++) {
        const userKey = keys[i];
        if (!hasOwn(votesByUser, userKey)) continue;
        const arr = votesByUser[userKey];
        if (!Array.isArray(arr) || arr.length === 0) continue;
        const picked = poll.o.multi ? arr : [arr[0]];
        const seen = Object.create(null);
        let countedAny = false;
        for (let j = 0; j < picked.length; j++) {
          const idx = picked[j];
          if (typeof idx === "number" && Number.isInteger(idx) && idx >= 0 && idx < count) {
            const k = String(idx);
            if (!hasOwn(seen, k)) {
              seen[k] = true;
              totals[idx] += 1;
              countedAny = true;
            }
          }
        }
        if (countedAny) voters += 1;
      }
    }
    return { totals, voters };
  }

  // مولدات التحقق للرندر (W5-ب): نفس صرامة البناة — ظرف مشوه لا يدخل مسار العرض
  // أبدًا، فيسقط للمسار النصي الاحتياطي بدل استثناء يكسر معالج الرسائل (درس RV-ع3)
  function isPollEnv(env) {
    if (!env || typeof env !== "object" || Array.isArray(env)) return false;
    if (!hasOwn(env, "k") || env.k !== "poll" || !hasOwn(env, "o")) return false;
    const o = env.o;
    if (!o || typeof o !== "object" || Array.isArray(o)) return false;
    if (!hasOwn(o, "pid") || !validId(o.pid)) return false;
    if (!hasOwn(o, "q") || typeof o.q !== "string" || !o.q.trim()) return false;
    if (!hasOwn(o, "opts") || !Array.isArray(o.opts) || o.opts.length < 2) return false;
    for (let i = 0; i < o.opts.length; i++) {
      if (typeof o.opts[i] !== "string" || !o.opts[i].trim()) return false;
    }
    return true;
  }

  function isVoEnv(env) {
    if (!env || typeof env !== "object" || Array.isArray(env)) return false;
    if (!hasOwn(env, "k") || env.k !== "vo" || !hasOwn(env, "o")) return false;
    const o = env.o;
    if (!o || typeof o !== "object" || Array.isArray(o)) return false;
    if (!hasOwn(o, "id") || !validId(o.id)) return false;
    if (!hasOwn(o, "ty") || (o.ty !== "text" && o.ty !== "media")) return false;
    if (!hasOwn(o, "v") || typeof o.v !== "string" || !o.v) return false;
    return true;
  }

  function isVoteEnv(env) {
    if (!env || typeof env !== "object" || Array.isArray(env)) return false;
    if (!hasOwn(env, "k") || env.k !== "vote" || !hasOwn(env, "o")) return false;
    const o = env.o;
    if (!o || typeof o !== "object" || Array.isArray(o)) return false;
    if (!hasOwn(o, "pid") || !validId(o.pid)) return false;
    if (!hasOwn(o, "idx") || !Array.isArray(o.idx) || o.idx.length === 0) return false;
    for (let i = 0; i < o.idx.length; i++) {
      if (typeof o.idx[i] !== "number" || !Number.isInteger(o.idx[i]) || o.idx[i] < 0 || o.idx[i] >= MAX_OPTIONS) return false;
    }
    return true;
  }

  // 6) إعادة التوجيه — تجريد هوية المرسل الأصلية وزمنها لمنع تسرب سلسلة التوجيه
  function forwardPayload(sourceEnv) {
    if (!sourceEnv || typeof sourceEnv !== "object" || Array.isArray(sourceEnv)) return null;
    if (hasOwn(sourceEnv, "k") && sourceEnv.k === "vo") return null; // عرض مرة واحدة لا يُعاد توجيهه

    if (typeof sourceEnv.text === "string" && hasOwn(sourceEnv, "text")) {
      const t = sourceEnv.text.trim();
      if (!t) return null;
      return { k: "fwd", o: { ty: "text", t: t.slice(0, 4000) } };
    }
    if (hasOwn(sourceEnv, "k") && sourceEnv.k === "sticker" && hasOwn(sourceEnv, "s")) {
      return { k: "sticker", s: Object.assign({}, sourceEnv.s) };
    }
    if (hasOwn(sourceEnv, "k") && sourceEnv.k === "offer" && hasOwn(sourceEnv, "o")) {
      return { k: "offer", o: Object.assign({}, sourceEnv.o) };
    }
    return null;
  }

  // 7) طابور جدولة محلي — صفر ميتاداتا خادمية: sendAt لا يترك الجهاز إطلاقًا
  // (ADR-013 فئة 1؛ التسليم الموثوق عبر الخادم فئة 2 تحتاج إفصاح trust.html)
  function createLocalScheduleItem(existingList, input) {
    const list = Array.isArray(existingList) ? existingList.slice() : [];
    if (list.length >= MAX_SCHEDULES) return null;
    if (!input || typeof input !== "object" || Array.isArray(input)) return null;

    const id = validId(input.id);
    const convId = validId(input.convId);
    const text = cleanStr(input.text, 2000);
    const sendAt = input.sendAt;
    const nowMs = typeof input.nowMs === "number" && Number.isFinite(input.nowMs) ? input.nowMs : Date.now();

    if (!id || !convId || !text) return null;
    if (typeof sendAt !== "number" || !Number.isFinite(sendAt) || sendAt <= nowMs) return null;

    list.push({ id, convId, text, sendAt: Math.floor(sendAt), status: "pending" });
    return list;
  }

  function getDueSchedules(list, nowMs) {
    if (!Array.isArray(list)) return { due: [], remaining: [] };
    const now = typeof nowMs === "number" && Number.isFinite(nowMs) ? nowMs : Date.now();
    const due = [];
    const remaining = [];
    for (let i = 0; i < list.length; i++) {
      const item = list[i];
      if (!item || typeof item !== "object" || item.status !== "pending") continue;
      if (typeof item.sendAt === "number" && item.sendAt <= now) due.push(item);
      else remaining.push(item);
    }
    return { due, remaining };
  }

  return {
    VALID_TTL_SEC,
    isSelfChat,
    chatTimerEnv,
    effectiveTtl,
    viewOnceEnv,
    consumeViewOnce,
    pinEnv,
    isPinEnv,
    pollEnv,
    isPollEnv,
    voteEnv,
    isVoteEnv,
    isVoEnv,
    tallyPoll,
    forwardPayload,
    createLocalScheduleItem,
    getDueSchedules,
  };
});
