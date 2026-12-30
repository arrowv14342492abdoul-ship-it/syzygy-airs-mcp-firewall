FROM node:22-alpine AS runtime

LABEL org.opencontainers.image.title="SYZYGY AIRS MCP Zero-Trust Firewall" \
      org.opencontainers.image.vendor="Syzygy Holdings B.V. / Syzygy Defense, Inc." \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN addgroup -S syzygy && adduser -S -G syzygy syzygy
WORKDIR /app

COPY package.json ./
COPY src/ ./src/
COPY bin/ ./bin/

RUN chown -R syzygy:syzygy /app
USER syzygy

ENV NODE_ENV=production \
    PORT=8088

EXPOSE 8088

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8088/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "src/index.mjs", "--serve"]
