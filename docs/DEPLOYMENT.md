# Deploying BHEESHMA

## What runs
| Service | Image | Purpose | Networks |
|---|---|---|---|
| `db` | postgres:16 | data, row-level security | internal |
| `redis` | redis:7 (password, no persistence) | shared login rate limits, worker heartbeats | internal |
| `migrate` | backend image | **one-shot**: `alembic upgrade head` + seed roles / first Super Admin, with the schema-owner password | internal |
| `api` | backend image | FastAPI, connects as the restricted `bheeshma_app` role | internal, web |
| `worker` | backend image | scan runner (Nmap, SSLyze, DNS, HTTP, ZAP client, Bandit, Semgrep) | internal, scan |
| `zap` | zaproxy (profile `zap`, optional) | OWASP ZAP daemon | scan, internal |
| `web` | nginx-unprivileged | static React app + `/api` proxy, security headers | web |

`internal` has no outbound access. The API sits on `web` (it needs outbound for Gemini, SMTP and HTTP ownership checks). Scans run from the worker on `scan`.

## First start
1. `cp .env.example .env` and fill: `OWNER_DB_PASSWORD`, `APP_DB_PASSWORD`, `REDIS_PASSWORD`, `JWT_SECRET` (≥32 random chars), `FIELD_ENCRYPTION_KEY` (`python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`), `BHEESHMA_ADMIN_EMAIL`, `BHEESHMA_ADMIN_PASSWORD`. Compose refuses to start if a required secret is missing; there are no defaults.
2. `docker compose up -d --build`
3. Put TLS in front of `web` (load balancer, Caddy, Traefik, or nginx with certificates). **The refresh cookie is `Secure`; login will not work over plain HTTP** unless you set `COOKIE_SECURE=false` for a local trial. Set `APP_BASE_URL` to the public https URL.
4. Sign in as the Super Admin, enrol MFA, then **remove `BHEESHMA_ADMIN_PASSWORD` from `.env`** (only the `migrate` job ever receives it).
5. Super Admin → Configuration: SMTP, security/API limits, scanners (ZAP URL/key), optional AI (Gemini key + model).

## Data and backups
Volumes: `pgdata` (database), `evidence` (raw scanner output, SHA-256 recorded in DB), `reports` (report snapshots, hash recorded), `uploads` (source archives), `audit` (audit anchors). Back up `pgdata` with `pg_dump` (or volume snapshots) **together with** `evidence` and `reports`. `FIELD_ENCRYPTION_KEY` protects stored secrets (SMTP, API keys, MFA seeds): store it separately from the database backups; without it those values are unrecoverable.

## Audit-log anchoring (do this)
The audit log is hash-chained, and the application role cannot UPDATE/DELETE it. To also detect truncation or a full rewrite by someone with database-owner access, write an anchor regularly and copy it off the host:
```
docker compose exec api python -m app.audit.anchor            # e.g. hourly via cron
docker compose exec api python -m app.audit.anchor --verify   # exit code 1 on any mismatch; also GET /api/v1/audit/verify
```
Anchors accumulate in the `audit` volume (`audit-anchors.jsonl`). Ship that file to storage the database operator cannot modify (WORM bucket, separate log host); an anchor kept only on the same host protects less.

## Upgrades
`docker compose pull && docker compose up -d --build`. The `migrate` job applies new migrations before `api` and `worker` start. To migrate manually: `alembic upgrade head` (set `MIGRATION_DATABASE_URL` to the owner connection if the app uses the restricted role).

## Scaling and limits
- `API_WORKERS` sets API processes; the shared Redis limiter keeps login limits correct across them. Without Redis each process counts separately (monitoring reports this).
- The scan queue is the database; run more `worker` replicas to scan more targets concurrently. Web (ZAP) jobs never overlap.
- Behind a proxy, set `FORWARDED_ALLOW_IPS` to the proxy address instead of `*` if the API port is reachable by anything else.

## Verified vs not verified in this repository
Verified here: migrations (up, check, down, up) and RLS on a real PostgreSQL 16 with the restricted role; the full test suite on SQLite, on PostgreSQL, and as the restricted role; Redis limiter against a real Redis; `docker compose config` validation; the entrypoint steps run by hand (owner migrates, restricted role serves). **Not verified:** building the Docker images and running the containers end to end (no Docker daemon was available while developing), ZAP against a live daemon, and live Gemini calls. Do a first-run check on a staging host before production.
