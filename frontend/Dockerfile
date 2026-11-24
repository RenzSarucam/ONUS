# NOTE: this project's lockfile is package-lock.json (npm), not
# pnpm-lock.yaml â€” verified by inspection, not assumed. A pnpm build with
# --frozen-lockfile would fail immediately since no pnpm lockfile exists.
# Reviewed 2026-11-19: Node 24 LTS Alpine manifest index, pinned for rebuilds.
ARG NODE_BASE=node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5
FROM scratch AS dependency_archives
FROM ${NODE_BASE} AS builder
ARG REQUIRE_ACCEPTANCE_ARCHIVES=0
WORKDIR /app
COPY package.json package-lock.json ./
COPY scripts/install-locked.mjs ./scripts/
RUN --mount=type=bind,from=dependency_archives,target=/archives --mount=type=cache,target=/root/.npm \
    if [ "$REQUIRE_ACCEPTANCE_ARCHIVES" = 1 ]; then npm_config_cache=/root/.npm node scripts/install-locked.mjs /archives; \
    else npm ci --include=dev --maxsockets=3 --loglevel=http --prefer-offline --fetch-retries=5 --fetch-retry-mintimeout=10000 --fetch-retry-maxtimeout=120000 --fetch-timeout=300000 --no-audit --no-fund; fi
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
# next.config.mjs's rewrites() is evaluated ONCE at `next build` time and
# baked into routes-manifest.json â€” NOT re-evaluated per-request at runtime,
# even with output: 'standalone' (verified: a runtime-only `environment:` in
# docker-compose.yml was silently ignored, proxy kept hitting localhost:8000
# from inside the container). So the backend URL must be supplied as a build
# ARG, present while `npm run build` actually runs.
ARG NEXT_INTERNAL_API_URL=http://backend:8000
ENV NEXT_INTERNAL_API_URL=$NEXT_INTERNAL_API_URL
RUN npm run build

FROM ${NODE_BASE} AS runner
LABEL io.onus.acceptance.component="frontend"
WORKDIR /app
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV HOSTNAME=0.0.0.0 PORT=3000
COPY --from=builder --chown=node:node /app/.next/standalone ./
COPY --from=builder --chown=node:node /app/.next/static ./.next/static
COPY --from=builder --chown=node:node /app/public ./public
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["node", "-e", "fetch('http://127.0.0.1:3000/').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
CMD ["node", "server.js"]
