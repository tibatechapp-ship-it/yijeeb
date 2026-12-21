# ============================================================
# يجيب — صورة Docker واحدة تعمل على كل المنصات
#   docker compose up -d        (الأسهل)
# أو:
#   docker build -t yijeeb .
#   docker run -d -p 3000:3000 -v yijeeb-data:/data --name yijeeb yijeeb
# ============================================================
# TYB-8: Node 24 موحّد مع CI — ML-KEM-768 (PQ_ENABLED=1) يتطلب Node ≥ 24 / OpenSSL ≥ 3.5
FROM node:24-alpine

ENV NODE_ENV=production

WORKDIR /opt/yijeeb

# الاعتماديات أولًا (طبقة تُخزَّن مؤقتًا)
COPY server/package.json server/package-lock.json ./server/
RUN cd server && npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

# الكود + العميل
COPY app ./app
# مراجعة 2026-12-21 (م3): الخطوط الجذرية — server.js يقدم /fonts من ../fonts
# وapp/index.html يطلب /fonts/fonts.css؛ بلا هذا السطر ترجع ورقة الخطوط 404
# وتصمت الواجهة إلى خط بديل داخل الحاوية (نجاح /health وحده لا يكشفه)
COPY fonts ./fonts
COPY server ./server
COPY scripts/docker-entrypoint.sh ./scripts/docker-entrypoint.sh
RUN chmod +x scripts/docker-entrypoint.sh

# مجلد البيانات الدائم
RUN mkdir -p /data && chown -R node:node /data /opt/yijeeb
USER node
ENV DATA_DIR=/data

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/health >/dev/null 2>&1 || exit 1

CMD ["sh", "scripts/docker-entrypoint.sh"]
