// eslint.config.mjs — بوابة الجودة (ADR: جودة الكود 2026-12-17)
// قواعد core حصرًا بلا اعتماديات خارجية؛ أخطاء فعلية لا أسلوبية.
export default [
  {
    ignores: [
      "server/node_modules/**",
      "server/agents/**",     // كود مولّد ومحكم بمساره الخاص (اختباره مستقل)
      "server/tests/**",      // الاختبارات مغطاة node:test — تشملها البوابة لاحقًا
      "app/vendor/**",
      "app/webxdc/**",
    ],
  },
  {
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: "commonjs",
      globals: {
        require: "readonly", module: "writable", exports: "writable",
        process: "readonly", Buffer: "readonly", console: "readonly",
        __dirname: "readonly", __filename: "readonly",
        setTimeout: "readonly", setInterval: "readonly", clearTimeout: "readonly",
        clearInterval: "readonly", globalThis: "writable",
        performance: "readonly", fetch: "readonly", URL: "readonly",
        crypto: "readonly", TextEncoder: "readonly", TextDecoder: "readonly",
        localStorage: "writable", sessionStorage: "writable", atob: "readonly", btoa: "readonly",
        CustomEvent: "readonly", Event: "readonly", self: "writable",
        AbortController: "readonly", AbortSignal: "readonly", URLSearchParams: "readonly", // AbortSignal: مهلة JWKS (مراجعة 2026-12-20)
        indexedDB: "readonly", navigator: "readonly", window: "writable",
        YijIdentityStore: "readonly", YijVault: "readonly", // W3: وحدات العميل العالمية (identity-store/vault)
        document: "readonly", location: "writable", history: "writable",
        alert: "writable", prompt: "writable",
        WebSocket: "readonly", io: "writable", undefined: "readonly",
        JSON: "readonly", Math: "readonly", Date: "readonly", Object: "readonly",
        Array: "readonly", String: "readonly", Number: "readonly", Boolean: "readonly",
        Map: "readonly", Set: "readonly", Promise: "readonly", Error: "readonly",
        TypeError: "readonly", RangeError: "readonly", BigInt: "readonly",
        Uint8Array: "readonly", DataView: "readonly", RegExp: "readonly",
        parseFloat: "readonly", parseInt: "readonly", isNaN: "readonly",
        encodeURIComponent: "readonly", decodeURIComponent: "readonly",
        structuredClone: "readonly", FormData: "readonly", Blob: "readonly",
        Response: "readonly", Headers: "readonly", Request: "readonly",
        YijCrypto: "writable", YijRatchet: "writable", YijVault: "writable",
        YijXdcSign: "writable", // مراجعة 2026-12: تحقق التوقيع وقت التشغيل (v4-د1)
        emitWithOutbox: "writable", newLocalId: "writable", // وحدات العميل الصغيرة تستهلك مسار الإرسال الرسمي (v4-د8)
        YijFanout: "writable", YijPQ: "writable", YijWebXDC: "writable",
        YijAppLock: "writable", YijWords: "writable", YijASR: "writable",
        YijSign: "writable", YijI18n: "writable", YijMedia: "writable",
        YijBroadcast: "writable", YijCatalog: "writable", YijConvLabels: "writable",
        YijGoogle: "writable", YijIdentity: "writable", YijInsights: "writable", YijTofu: "writable",
        YijListFilters: "writable", YijLocalRules: "writable", YijMerchant: "writable",
        YijReactions: "writable", YijVSearch: "writable", YijAssistant: "writable",
        YijUtil: "writable", // الحزمة النقية المستخرجة (ADR-010 م2) — util-core.js
<<<<<<< HEAD
        YijTabLock: "writable", YijOfferCard: "writable", YijSticker: "writable", // W4: الوحدات التمييزية
        YijChatBasics: "writable", YijAiAssist: "writable",
=======
        YijPrekeys: "writable", // الحزمة 8 (النصف الأول): تخزين وتزويد المفاتيح المسبقة — prekeys.js (ADR-010 م2)
>>>>>>> b3a0e22 (refactor(app): ADR-010 م2 — استخراج prekeys.js (الحزمة 8: النصف الأول))
        YijAgents: "writable", YijAudio: "writable", YijXDC: "writable",
        t: "writable", applyI18n: "writable", qrcode: "readonly",
        caches: "readonly", clients: "readonly", confirm: "readonly",
        Audio: "readonly", BarcodeDetector: "readonly", File: "readonly", BroadcastChannel: "readonly",
        MediaRecorder: "readonly", MessageChannel: "readonly", Notification: "readonly",
        Option: "readonly", RTCPeerConnection: "readonly", TransformStream: "readonly",
        XMLHttpRequest: "readonly", addEventListener: "writable", removeEventListener: "writable",
        postMessage: "writable", requestAnimationFrame: "readonly",
      },
    },
    rules: {
      // جوهر eslint:recommended — أخطاء فعلية تصاد برمجية حقيقية
      "no-undef": "error",
      "no-unused-vars": ["error", { args: "after-used", argsIgnorePattern: "^_", caughtErrors: "none", varsIgnorePattern: "^_" }],
      "no-redeclare": "error",
      "no-const-assign": "error",
      "no-dupe-args": "error",
      "no-dupe-keys": "error",
      "no-duplicate-case": "error",
      "no-func-assign": "error",
      "no-import-assign": "error",
      "no-obj-calls": "error",
      "no-self-assign": "error",
      "no-shadow-restricted-names": "error",
      "no-unreachable": "error",
      "no-unsafe-negation": "error",
      "no-unsafe-optional-chaining": "error",
      "no-class-assign": "error",
      "no-sparse-arrays": "error",
      "no-template-curly-in-string": "warn",
      "no-else-return": "off",
      // قواعد أمان/جودة إضافية
      "no-prototype-builtins": "error",
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "no-fallthrough": "error",
      "no-regex-spaces": "error",
      "no-loss-of-precision": "error",
      "no-misleading-character-class": "error",
      "no-async-promise-executor": "error",
      "no-empty": ["error", { allowEmptyCatch: true }], // التقاط متعمد شائع وموثق في هذا الكود
      // إطفاء مقصود: نمط حالة الرتشة/الخزنة يعدّل خصائصه بعد await — الحالة محلية
      // لكل خيط/مفتاح ولا سباق فعليًا (false positive معروف للقاعدة مع الخصائص)
      "require-atomic-updates": "off",
      "no-var": "error",
    },
  },
];
