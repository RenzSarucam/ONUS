# NOTE: this project's lockfile is package-lock.json (npm), not
# pnpm-lock.yaml â€” verified by inspection, not assumed. A pnpm build with
# --frozen-lockfile would fail immediately since no pnpm lockfile exists.
# Pulled from AWS's public ECR mirror of Docker Hub official images to avoid
# Docker Hub's anonymous pull rate limit failing CI builds (identical image).
ARG NODE_BASE=public.ecr.aws/docker/library/node:20-alpine
FROM scratch AS dependency_archives
FROM ${NODE_BASE} AS builder
ARG REQUIRE_ACCEPTANCE_ARCHIVES=0
WORKDIR /app
COPY package.json package-lock.json ./
COPY scripts/install-locked.mjs ./scripts/
RUN --mount=type=bind,from=dependency_archives,target=/archives --mount=type=cache,target=/root/.npm \
    if [ "$REQUIRE_ACCEPTANCE_ARCHIVES" = 1 ]; then npm_config_cache=/root/.npm node scripts/install-locked.mjs /archives; \
    else npm ci --maxsockets=3 --loglevel=http --prefer-offline --fetch-retries=5 --fetch-retry-mintimeout=10000 --fetch-retry-maxtimeout=120000 --fetch-timeout=300000 --no-audit --no-fund; fi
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
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static
COPY --from=builder /app/public ./public
EXPOSE 3000
CMD ["node", "server.js"]
