# Docker — Windows Dojo

Production Docker setup for the Windows Dojo training platform (Next.js 16, standalone output).

## Files

| File | Purpose |
|---|---|
| `Dockerfile` | 3-stage build: `oven/bun:1` (deps → build) → `node:22-slim` (runtime, non-root) |
| `.dockerignore` | Keeps image lean (no node_modules, logs, upload/download, skills, etc.) |
| `docker-compose.yml` | One-service stack with healthcheck, volume and restart policy |

## Quick start

```bash
# with compose (recommended)
docker compose up -d --build

# or plain docker
docker build -t windows-dojo:latest .
docker run -d --name windows-dojo -p 3000:3000 -v "$PWD/db:/app/db" windows-dojo:latest
```

Open http://localhost:3000

## Details

- **Port** — `3000` (override with `-p 8080:3000` or `PORT` env).
- **Healthcheck** — built-in, polls `/api`; container turns `healthy` once the app responds.
- **Persistence** — `./db` (SQLite scaffold DB) is bind-mounted; the app itself is fully
  self-contained inside the image (standalone build: server.js + traced node_modules + static).
- **Security** — runs as non-root `node` user, `init: true` for clean signal handling.
- **Base images** — bun 1.x on Debian (glibc, matches lockfile) for build; Node 22 slim
  (glibc) at runtime so Prisma/sharp binaries stay compatible.
- `.env` is **not** copied into the image — runtime config comes from `ENV` in the
  Dockerfile / `environment:` in compose (`DATABASE_URL=file:/app/db/custom.db`).

## Useful commands

```bash
docker compose logs -f          # follow logs
docker compose restart          # restart
docker compose down             # stop & remove
docker compose up -d --build    # rebuild after code changes
docker compose ps               # check health status
```
