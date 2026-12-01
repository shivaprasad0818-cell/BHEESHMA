# BHEESHMA backend – Vercel deployment

## Vercel project settings

- Root Directory: `backend`
- Framework Preset: `Other`
- Build Command: leave blank / default
- Output Directory: leave blank / default
- Install Command: leave blank / default (Vercel installs `requirements.txt`)
- Python entry point: `api/index.py`

## Required Production environment variables

Set these in **Vercel → Project → Settings → Environment Variables**, selecting
Production (and Preview too if you deploy preview branches):

| Name | Value |
|---|---|
| `DATABASE_URL` | Neon PostgreSQL connection string for the restricted application role; use `postgresql+psycopg://...` and SSL |
| `JWT_SECRET` | Random secret of at least 32 characters |
| `FIELD_ENCRYPTION_KEY` | Valid Fernet key (command below) |

Generate secrets locally (do not commit them):

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Recommended deployment settings for Vercel + remote worker:

```env
DB_SERVERLESS=true
REPORT_STORAGE=db
UPLOADS_ENABLED=false
SCAN_WORKER_MODE=remote
COOKIE_SECURE=true
COOKIE_SAMESITE=none
CORS_ORIGINS=https://YOUR_USERNAME.github.io
APP_BASE_URL=https://YOUR_USERNAME.github.io/YOUR_REPOSITORY/
REDIS_URL=rediss://...
```

`REDIS_URL` is needed for Redis-backed rate limiting/worker coordination. Use
the TLS URL from Upstash. `CORS_ORIGINS` is the origin only (no repository path).

After changing variables, redeploy the latest deployment.

## Health checks

- `https://YOUR-API-DOMAIN/` – basic service status
- `https://YOUR-API-DOMAIN/api/v1/health` – API liveness
- `https://YOUR-API-DOMAIN/api/v1/docs` – OpenAPI docs when the real app starts

If required variables are missing, the function now responds with HTTP 503 JSON
listing the missing variable NAMES (never their values), instead of a generic
Vercel `FUNCTION_INVOCATION_FAILED` page. If application imports fail, check
Vercel Runtime Logs for the safe error class/message.

## Database migrations

Run migrations from a trusted local machine or one-off job, not during each
serverless request. Use a database-owner migration connection in the temporary
`MIGRATION_DATABASE_URL` variable, then run from `backend/`:

```bash
python -m venv .venv
# activate the environment, then:
pip install -r requirements.txt
# Set DATABASE_URL and MIGRATION_DATABASE_URL in your shell.
alembic upgrade head
```

Do not use the database owner URL as the runtime `DATABASE_URL`. Keep secrets out
of GitHub and never paste them into support chats or screenshots.

## Important limitations

Vercel is for the HTTP API, not the long-running Nmap/scan worker. Run the worker
using the supplied Docker configuration on a continuously running Docker host.
Evidence and report files must use durable object storage or database storage;
Vercel `/tmp` is ephemeral.
