// ============================================================
// Yijeeb Sticker-Env — ملصقات عربية تراثية معمارية (~220 بايت للرسالة) — W4-م3
// تُرسل داخل الحاوية المشفرة { k: "sticker" } وتُرسم محليًا على Canvas
// 512×512 بخطوط المستودع المضمنة (Cairo/Amiri في fonts/) — لا رفع ملفات،
// لا تخزين خادمي، لا GIF APIs خارجية تسرّب كلمات البحث وIP (ADR-013).
// تصدير مزدوج: window.YijSticker في المتصفح، module.exports في Node.
// ============================================================
(function (root, factory) {
  const mod = factory();
  if (typeof window !== "undefined") window.YijSticker = mod;
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
})(typeof self !== "undefined" ? self : this, () => {
  "use strict";

  const FRAMES = ["andalusi", "najd", "shami", "rosette", "manuscript"];
  const FONTS = ["Amiri", "Cairo"];
  const PALETTES = Object.create(null);

  // لوحات محدودة مغلقة — hasOwn حصرًا فلا وصول لنموذج أولي مهما كان الإدخال
  Object.assign(PALETTES, {
    "emerald-gold": { bg: "#042F2E", bg2: "#0A4945", fg: "#FBF7EE", ac: "#D4A853" },
    "parchment-ink": { bg: "#F7F1E3", bg2: "#EDE2CC", fg: "#1D2C2A", ac: "#0F766E" },
    "teal-night": { bg: "#0C252E", bg2: "#123A44", fg: "#ECFDFB", ac: "#5EEAD4" },
    "clay-brass": { bg: "#5B2E22", bg2: "#733D2E", fg: "#FFF7ED", ac: "#E4BA6C" },
    "ivory-emerald": { bg: "#FAF8F4", bg2: "#E7F2EF", fg: "#042F2E", ac: "#0D9488" },
  });

  const MAX_TEXT = 42;
  const MAX_SUB = 28;
  const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

  function stickerEnv(input) {
    if (!input || typeof input !== "object" || Array.isArray(input)) return null;
    if (typeof input.text !== "string") return null;
    const text = input.text.trim().slice(0, MAX_TEXT);
    if (!text) return null;

    const frame = typeof input.frame === "string" && FRAMES.indexOf(input.frame) >= 0
      ? input.frame
      : "andalusi";
    const font = typeof input.font === "string" && FONTS.indexOf(input.font) >= 0
      ? input.font
      : "Amiri";
    const pal = typeof input.pal === "string" && hasOwn(PALETTES, input.pal)
      ? input.pal
      : "emerald-gold";

    const s = { t: text, f: frame, fn: font, p: pal };
    if (typeof input.sub === "string" && input.sub.trim()) {
      s.sub = input.sub.trim().slice(0, MAX_SUB);
    }
    return { k: "sticker", s };
  }

  function isStickerEnv(env) {
    if (!env || typeof env !== "object" || Array.isArray(env)) return null;
    if (!hasOwn(env, "k") || env.k !== "sticker") return null;
    if (!hasOwn(env, "s") || !env.s || typeof env.s !== "object" || Array.isArray(env.s)) {
      return null;
    }
    const s = env.s;
    if (!hasOwn(s, "t")) return null;
    return stickerEnv({
      text: hasOwn(s, "t") ? s.t : null,
      sub: hasOwn(s, "sub") ? s.sub : "",
      frame: hasOwn(s, "f") ? s.f : "andalusi",
      font: hasOwn(s, "fn") ? s.fn : "Amiri",
      pal: hasOwn(s, "p") ? s.p : "emerald-gold",
    });
  }

  // بوابة خصوصية تنزيل الحالة داخل الحمولة المشفرة للقصة — صراحة بالتصميم
  function canDownloadStory(storyMeta) {
    return !!(storyMeta && typeof storyMeta === "object" && storyMeta.allowDownload === true);
  }

  // يعتمد خطوطًا محلية مضمنة في /fonts — متوافق مع CSP الصارم بلا طلبات خارجية
  function renderToCanvas(canvas, validEnv) {
    const checked = isStickerEnv(validEnv);
    if (!checked || !canvas || typeof canvas.getContext !== "function") return false;
    try {
      const { t, sub, f, fn, p } = checked.s;
      const pal = PALETTES[p];
      const size = 512;
      canvas.width = size;
      canvas.height = size;
      const ctx = canvas.getContext("2d");
      if (!ctx) return false;

      ctx.clearRect(0, 0, size, size);
      ctx.direction = "rtl";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";

      const grad = ctx.createLinearGradient(0, 0, size, size);
      grad.addColorStop(0, pal.bg);
      grad.addColorStop(1, pal.bg2);

      ctx.beginPath();
      if (f === "rosette") {
        for (let i = 0; i < 16; i++) {
          const a = (Math.PI / 8) * i - Math.PI / 2;
          const r = i % 2 === 0 ? 226 : 188;
          const x = size / 2 + Math.cos(a) * r;
          const y = size / 2 + Math.sin(a) * r;
          if (i === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.closePath();
      } else if (f === "andalusi") {
        ctx.moveTo(76, 434);
        ctx.lineTo(76, 198);
        ctx.quadraticCurveTo(76, 102, 256, 54);
        ctx.quadraticCurveTo(436, 102, 436, 198);
        ctx.lineTo(436, 434);
        ctx.quadraticCurveTo(436, 456, 412, 456);
        ctx.lineTo(100, 456);
        ctx.quadraticCurveTo(76, 456, 76, 434);
        ctx.closePath();
      } else if (typeof ctx.roundRect === "function") {
        ctx.roundRect(44, 96, 424, 320, 32);
      } else {
        // نوافذ بلا roundRect — مستطيل بسيط بنفس الإحداثيات
        ctx.rect(44, 96, 424, 320);
      }
      ctx.fillStyle = grad;
      ctx.fill();
      ctx.lineWidth = 5;
      ctx.strokeStyle = pal.ac;
      ctx.stroke();

      ctx.fillStyle = pal.fg;
      ctx.font = "700 " + (t.length > 22 ? 46 : 58) + 'px "' + fn + '", "Cairo", sans-serif';
      ctx.fillText(t, size / 2, sub ? 248 : 264, 340);

      if (sub) {
        ctx.fillStyle = pal.ac;
        ctx.font = '600 22px "Cairo", sans-serif';
        ctx.fillText(sub, size / 2, 342, 300);
      }
      return true;
    } catch {
      // أي فشل رسم (سياق مقفل/رسمة غير مدعومة) = فشل سليم لا استثناء
      return false;
    }
  }

  return {
    FRAMES,
    FONTS,
    PALETTES,
    stickerEnv,
    isStickerEnv,
    canDownloadStory,
    renderToCanvas,
  };
});
