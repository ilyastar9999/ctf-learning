# syntax=docker/dockerfile:1
#
# Windows Dojo — production image
# Multi-stage build:
#   deps    — install dependencies with bun (bun.lock)
#   builder — prisma generate + next build (standalone output)
#   runner  — slim Node.js runtime, non-root, self-contained server

############################
# 1. Dependencies
############################
FROM oven/bun:1 AS deps
WORKDIR /app

COPY package.json bun.lock ./
RUN bun install --frozen-lockfile

############################
# 2. Build
############################
FROM oven/bun:1 AS builder
WORKDIR /app

ENV NEXT_TELEMETRY_DISABLED=1

COPY --from=deps /app/node_modules ./node_modules
COPY . .

# Generate Prisma client (scaffold DB layer; harmless if unused)
RUN bunx prisma generate

# next build (output: "standalone") + copies .next/static and public
# into .next/standalone — see "build" script in package.json
RUN bun run build

############################
# 3. Runtime
############################
FROM node:22-slim AS runner
WORKDIR /app

ENV NODE_ENV=production \
    PORT=3000 \
    HOSTNAME=0.0.0.0 \
    NEXT_TELEMETRY_DISABLED=1 \
    DATABASE_URL=file:/app/db/custom.db

# openssl for Prisma engines, ca-certificates for outbound HTTPS
RUN apt-get update -qq \
 && apt-get install -y --no-install-recommends openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Self-contained standalone server (server.js + traced node_modules + static + public)
COPY --from=builder --chown=node:node /app/.next/standalone ./

# SQLite scaffold DB — override/persist via volume mount (./db:/app/db)
COPY --from=builder --chown=node:node /app/db ./db

USER node
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/api').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
