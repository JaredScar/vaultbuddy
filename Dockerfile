FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json* tsconfig.json ./
RUN npm ci || npm install
COPY src ./src
RUN npx tsc -p tsconfig.json && npm prune --omit=dev

FROM node:22-alpine
# Official Bitwarden CLI. 2026.11.1 is the release whose export/import flags this
# image is written against (`bw export --password` prompts; `bw import --passwordenv`).
# A live vault was not certified in CI — pin stays on this version until that run.
ARG BW_CLI_VERSION=2026.11.1
RUN npm install -g @bitwarden/cli@${BW_CLI_VERSION} && npm cache clean --force \
 && apk add --no-cache tini tzdata
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json ./
RUN mkdir -p /config /data && chown -R node:node /config /data
USER node
ENV VAULTBUDDY_CONFIG=/config/vaultbuddy.json \
    VAULTBUDDY_DATA_DIR=/data \
    VAULTBUDDY_WORK_DIR=/tmp/vaultbuddy \
    NODE_ENV=production
VOLUME ["/config", "/data"]
# 7787 = buddy endpoint (expose to your buddy via Tailscale / port forward / reverse proxy)
# 7788 = local dashboard
EXPOSE 7787 7788
HEALTHCHECK --interval=60s --timeout=5s CMD wget -qO- http://127.0.0.1:7787/v1/health >/dev/null 2>&1 || wget --no-check-certificate -qO- https://127.0.0.1:7787/v1/health >/dev/null 2>&1 || exit 1
ENTRYPOINT ["/sbin/tini", "--", "node", "--no-warnings", "/app/dist/cli.js"]
CMD ["daemon"]
