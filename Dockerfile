# ==============================================================================
# WireGate All-in-One Container (Web-UI, Backend, WireGuard Kernel-Tools, NAT66)
# ==============================================================================
FROM node:22-bookworm-slim AS builder

WORKDIR /app
COPY package*.json ./
RUN if [ -f package-lock.json ]; then npm ci --legacy-peer-deps; else npm install --no-audit --no-fund --legacy-peer-deps; fi
COPY . .
RUN npm run build

FROM node:22-bookworm-slim AS runner

RUN DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    wireguard-tools \
    iptables \
    iproute2 \
    procps \
    ca-certificates \
    tini \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app

ENV NODE_ENV=production \
    PORT=3000 \
    WG_RUNTIME_ENABLED=true \
    WG_CONFIG_DIR=/etc/wireguard \
    WIREGATE_DATA_DIR=/app/data

COPY package*.json ./
RUN if [ -f package-lock.json ]; then npm ci --omit=dev --legacy-peer-deps; else npm install --omit=dev --no-audit --no-fund --legacy-peer-deps; fi && npm cache clean --force

COPY --from=builder /app/dist ./dist
COPY firebase-applet-config.json ./firebase-applet-config.json
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN chmod +x /usr/local/bin/docker-entrypoint.sh \
  && mkdir -p /app/data /etc/wireguard

EXPOSE 3000/tcp
EXPOSE 51820/udp

VOLUME ["/app/data", "/etc/wireguard"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3000/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
CMD ["node", "dist/server.js"]
