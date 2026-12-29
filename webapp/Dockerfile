# ============================================
# RedAmon Web Application - Production Dockerfile
# Multi-stage build for optimized production image
# ============================================

# The installed Core plugins. Compose names ./core-plugins here, which is outside this build's
# context; a build that names nothing makes a webapp without plugins.
FROM scratch AS core_plugins

# Stage 1: Dependencies
FROM node:22-slim@sha256:d649c27dae7ba0137b3cef5dd75baa422c08dc3d9e3fc0c23dfb172dc3cc6436 AS deps
# Debian packages come from snapshot.debian.org at a fixed instant, so a rebuild
# installs the same versions as the build that was tested (versions/pins.json).
ARG DEBIAN_SNAPSHOT=20261210T000000Z
RUN sed -i -e "s|http://deb.debian.org/debian-security|http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}|" \
           -e "s|http://deb.debian.org/debian|http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
    && printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99redamon-snapshot
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app

COPY package.json package-lock.json* ./
COPY prisma ./prisma
# Same retry/timeout tuning as the runner stage (npm config is per-stage: it
# writes /root/.npmrc, which does not carry across FROM). This is the heaviest
# download in the build, so it is the layer most likely to hit ECONNRESET.
RUN npm config set fetch-retries 5 && \
    npm config set fetch-retry-mintimeout 20000 && \
    npm config set fetch-retry-maxtimeout 180000 && \
    npm config set fetch-timeout 900000 && \
    npm ci --no-audit --no-fund && npm cache clean --force

# Stage 2: Builder
FROM node:22-slim@sha256:d649c27dae7ba0137b3cef5dd75baa422c08dc3d9e3fc0c23dfb172dc3cc6436 AS builder
WORKDIR /app

COPY --from=deps /app/node_modules ./node_modules
COPY . ./

# Their screens, routes and docs, checked against the build record. Into this stage only: the
# checkout is never written to.
COPY --from=core_plugins / /core-plugins/
RUN node scripts/place-core-plugins.mjs --plugins /core-plugins --docs /app/core-plugin-docs

ARG REDAMON_VERSION=0.0.0
ENV NEXT_PUBLIC_REDAMON_VERSION=$REDAMON_VERSION
# Single-origin deploy: bake the same-origin agent WebSocket URL so the browser
# never targets a public :8090. NEXT_PUBLIC_* is inlined by Next.js at build time,
# so this MUST be set before `npm run build`. Empty by default => runtime auto-detect
# (local dev falls back to ws://localhost:8090); the single-host deploy overlay sets
# it to wss://<host>/ws/agent so the chat WebSocket works behind nginx.
ARG NEXT_PUBLIC_AGENT_WS_URL=
ENV NEXT_PUBLIC_AGENT_WS_URL=$NEXT_PUBLIC_AGENT_WS_URL
ENV NEXT_TELEMETRY_DISABLED=1
ENV NODE_ENV=production
# Dummy DATABASE_URL for Prisma client generation at build time (not used at runtime)
ENV DATABASE_URL="postgresql://build:build@localhost:5432/build"
ENV NODE_OPTIONS=--max-old-space-size=4096

RUN npm run build

# Stage 3: Runner (Production)
FROM node:22-slim@sha256:d649c27dae7ba0137b3cef5dd75baa422c08dc3d9e3fc0c23dfb172dc3cc6436 AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1

ARG DEBIAN_SNAPSHOT=20261210T000000Z
RUN sed -i -e "s|http://deb.debian.org/debian-security|http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}|" \
           -e "s|http://deb.debian.org/debian|http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
    && printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99redamon-snapshot
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssl ca-certificates wget \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 1001 nodejs
RUN useradd --system --uid 1001 --gid nodejs --no-create-home nextjs

COPY --from=builder /app/public ./public

RUN mkdir .next
RUN chown nextjs:nodejs .next

# Pre-create data dirs so named volumes inherit correct ownership
RUN mkdir -p /data/reports && chown nextjs:nodejs /data/reports
RUN mkdir -p /data/js-recon-uploads && chown nextjs:nodejs /data/js-recon-uploads
RUN mkdir -p /data/js-recon-custom && chown nextjs:nodejs /data/js-recon-custom
# Supply-Chain (L1) SBOM/lockfile uploads. Missing here, the named volume was
# created by Docker as root:root and the webapp (uid 1001 nextjs) could not
# mkdir the per-project subdir - every upload failed with
#   EACCES: permission denied, mkdir '/data/supply-chain-uploads/<project>'
# surfaced to the operator only as "Failed to upload file".
RUN mkdir -p /data/supply-chain-uploads && chown nextjs:nodejs /data/supply-chain-uploads
# Installed plugins (docker-compose.plugins.yml mounts the `plugins` volume here). The
# runner image pre-creates its /plugins for uid 1001 too: Docker copies the first mounting
# image's ownership onto an empty volume, and either service may mount it first.
RUN mkdir -p /data/plugins && chown nextjs:nodejs /data/plugins
# What the webapp stages for the Core updater (docker-compose.core-updater.yml)
# and what the updater answers, which only it writes, as the owner of the checkout.
RUN mkdir -p /data/core-staging /data/core-status && chown nextjs:nodejs /data/core-staging && chmod 0777 /data/core-status

# Leverage output traces to reduce image size
# https://nextjs.org/docs/advanced-features/output-file-tracing
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static

# The installed Core plugins' own documentation, as the plugin's package holds it
COPY --from=builder --chown=nextjs:nodejs /app/core-plugin-docs ./core-plugin-docs

# CLI utility scripts (admin setup, password reset) and the RoE text extractor
COPY --from=builder --chown=nextjs:nodejs /app/scripts ./scripts
# The extractor runs as a child process, so its parsers reach the standalone
# output only through next.config.ts outputFileTracingIncludes. Prove they did.
RUN node scripts/roe-extract.mjs --self-test

# Prisma schema + CLI for automatic migration on startup
COPY --from=builder /app/prisma ./prisma
COPY --from=builder /app/node_modules/prisma/package.json /tmp/prisma-pkg.json
# npm retry/timeout tuning: this layer pulls the Prisma query-engine binaries
# (~100MB), and on a slow or flaky link the default single-shot fetch dies with
#   npm error code ECONNRESET / npm error network aborted
# killing the whole build. Retry with backoff instead of failing on one reset.
# Both versions are the ones package-lock.json locks, and the standalone output's
# copy of that lock pins their dependencies, so this resolves nothing new.
RUN PRISMA_VER=$(node -p "require('/tmp/prisma-pkg.json').version") && \
    BCRYPTJS_VER=$(node -p "require('/app/package-lock.json').packages['node_modules/bcryptjs'].version") && \
    npm config set fetch-retries 5 && \
    npm config set fetch-retry-mintimeout 20000 && \
    npm config set fetch-retry-maxtimeout 180000 && \
    npm config set fetch-timeout 900000 && \
    npm install --no-save "prisma@${PRISMA_VER}" "bcryptjs@${BCRYPTJS_VER}" && \
    npm cache clean --force && rm /tmp/prisma-pkg.json

# Entrypoint: migrate, sync schema to PostgreSQL, then start server.
#
# Order matters in BOTH directions around `db push`:
#   BEFORE  — the push carries --accept-data-loss and DROPS columns no longer in
#             schema.prisma. Anything that needs to read a dropped column has to
#             run first; the TruffleHog profile migration does, and it exits
#             non-zero on failure so the push never destroys the source data.
#             So does a column whose default is meant for new rows only: it is
#             added first with the value existing rows must keep, because the
#             push would fill them with the new default (the JS Recon TruffleHog
#             switch, off in the projects that predate it).
#   AFTER   — the push would also drop the FTS objects, the ingest role and the
#             engagement append-only trigger, so those are re-applied
#             immediately afterwards (§6.3). The trigger is what makes "an
#             authorization record cannot be rewritten" enforcement rather than
#             a model comment. The Tradecraft search triggers survive the push but
#             need the tables it creates, and a release may change them, so their
#             script runs after it and changes only what differs. The plugin
#             tables' one-active index and CHECK
#             constraints are re-checked here too (never fatal: the stores
#             enforce the same rules). Row fix-ups that need the pushed columns
#             (clamp-triage-review-budget, the one-time user-skill toggle,
#             Jev provider selection, the one-time move of the Tradecraft
#             tools' phases to their new default, each old chat's own
#             agent model, RBAC legacy-grant, Nuclei
#             template owner and instance settings backfills, the boot's
#             Root choice, and the conversion of kept legacy grants into
#             overrides, which acts only with RBAC_PERMISSIONS_ENABLED on)
#             run here too.
# The push itself is fatal: a webapp serving without the columns its code
# expects fails on every request that touches them, which is worse than a
# restart. compose restarts it (unless-stopped) once Postgres answers.
RUN printf '#!/bin/sh\nnode scripts/migrate-trufflehog-profiles.mjs 2>&1 || exit 1\nnode scripts/add-js-recon-trufflehog-column.mjs 2>&1 || exit 1\necho "Syncing Prisma schema..."\nnode scripts/db-push-locked.mjs db push --skip-generate --accept-data-loss --schema ./prisma/schema.prisma 2>&1 || exit 1\nnode scripts/apply-ingest-role.mjs 2>&1\nnode scripts/apply-traffic-fts.mjs 2>&1\nnode scripts/apply-tradecraft-search.mjs 2>&1\nnode scripts/apply-engagement-immutability.mjs 2>&1\nnode scripts/apply-plugin-constraints.mjs 2>&1 || echo "[plugins] constraint script failed"\nnode scripts/clamp-triage-review-budget.mjs 2>&1\nnode scripts/backfill-user-skill-toggles.mjs 2>&1\nnode scripts/backfill-jev-provider-selection.mjs 2>&1\nnode scripts/backfill-tradecraft-phases.mjs 2>&1\nnode scripts/backfill-code-analyst-phases.mjs 2>&1\nnode scripts/backfill-conversation-agent-model.mjs 2>&1\nnode scripts/backfill-rbac-legacy-grants.mjs 2>&1\nnode scripts/backfill-nuclei-template-owners.mjs 2>&1\nnode scripts/backfill-rbac-instance-settings.mjs 2>&1\nnode scripts/backfill-rbac-root.mjs 2>&1\nnode scripts/backfill-rbac-legacy-overrides.mjs 2>&1\nexec node scripts/serve.cjs\n' > /app/entrypoint.sh \
    && chmod +x /app/entrypoint.sh

USER nextjs

EXPOSE 3000

ENV PORT=3000
ENV HOSTNAME="0.0.0.0"

CMD ["/app/entrypoint.sh"]

# The release this image was built for. `./redamon.sh up` and `update` compare it with
# the checkout's VERSION: the orchestrator's code is mounted from the checkout, so an
# image older than the code runs beside a newer orchestrator (/app/VERSION is the
# mounted file, not this image's). Last, so a new release keeps the layers above cached.
ARG REDAMON_VERSION=0.0.0
LABEL org.redamon.version=$REDAMON_VERSION
