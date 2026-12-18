"use strict";
/* P0-04 — حارس أسماء الوصولية: يفشل عند أي زر بلا اسم أو حقل بلا تسمية في كل صفحات app/*.html
   اسم الزر المقبول: نص ظاهر أو aria-label/aria-labelledby (title وحده لا يكفي).
   تسمية الحقل المقبولة: aria-label/aria-labelledby أو label for أو حقل داخل <label>.
   المستثنى: type=hidden والعناصر المخفية (hidden / class*="hidden").
   يعمل في CI (خطوة بعد فحص i18n) — الصفر زرًا والصفر حقلًا هي القاعدة الوحيدة. */
const fs = require("fs");
const path = require("path");

const appDir = path.join(__dirname, "..", "app");
const files = fs.readdirSync(appDir).filter((f) => f.endsWith(".html"));
let badButtons = 0;
let badFields = 0;
const rows = [];

for (const f of files) {
  const src = fs.readFileSync(path.join(appDir, f), "utf8");
  const lineAt = (i) => src.slice(0, i).split("\n").length;

  // مجموعة معرفات الحقول المربوطة بـ<label for> والمعرفات داخل <label>…</label>
  const linked = new Set();
  for (const m of src.matchAll(/<label\b[^>]*\bfor="([^"]+)"/g)) linked.add(m[1]);
  for (const m of src.matchAll(/<label\b[^>]*>([\s\S]*?)<\/label>/g)) {
    for (const idm of m[1].matchAll(/\bid="([^"]+)"/g)) linked.add(idm[1]);
  }

  let m;
  const BTN = /<button\b([^>]*)>([\s\S]*?)<\/button>/g;
  while ((m = BTN.exec(src))) {
    const attrs = m[1];
    // نصوص العقدة البينية بتقسيم على الوسوم لا بتعقيم استبدالي
    // (نمط replace() الواعي بأنه «إزالة وسوم» يرفضه CodeQL — والتقسيم كافٍ لفحص الاسم النصي)
    const hasText = m[2].split(/<[^>]*>/).some((seg) => seg.trim().length > 0);
    const named = hasText ||
      /aria-label="[^"]+"/.test(attrs) || /aria-labelledby="[^"]+"/.test(attrs);
    if (!named) {
      badButtons++;
      rows.push(`${f}:${lineAt(m.index)} زر بلا اسم — ${attrs.trim().slice(0, 80)}`);
    }
  }

  const FIELD = /<(input|select|textarea)\b([^>]*?)\/?>/g;
  while ((m = FIELD.exec(src))) {
    const attrs = m[2];
    if (/type="hidden"/.test(attrs)) continue;
    if (/(?:\s|^)hidden(?:\s|=|$)/.test(attrs)) continue;
    if (/class="[^"]*hidden/.test(attrs)) continue;
    const id = (attrs.match(/\bid="([^"]+)"/) || [])[1];
    const labeled = /aria-label="[^"]+"/.test(attrs) || /aria-labelledby="[^"]+"/.test(attrs) ||
      (id && linked.has(id));
    if (!labeled) {
      badFields++;
      rows.push(`${f}:${lineAt(m.index)} حقل بلا تسمية — <${m[1]} ${attrs.trim().slice(0, 80)}`);
    }
  }
}

for (const r of rows) console.error("[a11y] " + r);
const label = `[a11y] الملفات=${files.length} أزرار بلا اسم=${badButtons} حقول بلا تسمية=${badFields}`;
if (badButtons || badFields) {
  console.error(label + " — يمنع الدمج");
  process.exit(1);
}
console.log(label + " — OK (الصفر زرًا والصفر حقلًا)");
