# Public hosting: API on Vercel, frontend on GitHub Pages

```
Browser ──► GitHub Pages (static React app)
   │
   └──────► Vercel (FastAPI serverless function) ──► Neon PostgreSQL   (data, row-level security)
                                       └─────────► Upstash Redis       (rate limits, worker status)
                                                         ▲
Your scan worker (VM / server / laptop, Docker) ─────────┘ reads jobs from the same DB, runs Nmap/SSLyze/...
```

## Read this first: what this setup can and cannot do
| Works | Does **not** work on Vercel |
|---|---|
| Login, MFA, roles, companies, assets, authorizations, findings triage, reports (PDF/HTML/CSV), AI analysis, audit log | **Running scans.** Vercel functions are short-lived, have no Nmap/SSLyze/Semgrep and no persistent disk. Scans need the separate **worker** (Part 6). Without a worker the Scans page shows "No scan worker is online". |
| | **Source-code scans** (zip upload): API and worker would need shared storage. Disabled (`UPLOADS_ENABLED=false`). |
| | **Audit anchors** written to a file: run `python -m app.audit.anchor` on the worker host (or any machine with DB access) instead. |

**Cookies and domains (important).** The login session is kept by an HttpOnly refresh cookie set by the API. Two layouts:
- **A. Recommended: one registrable domain.** Frontend `https://app.example.com` (GitHub Pages custom domain), API `https://api.example.com` (Vercel custom domain). Use `COOKIE_SAMESITE=strict`. Works in every browser.
- **B. Free default URLs:** frontend `https://<user>.github.io/<repo>/`, API `https://<project>.vercel.app`. These are different sites, so the cookie is third-party: use `COOKIE_SAMESITE=none`. Works in Chrome/Edge/Firefox; **Safari blocks it**, so Safari users are signed out on every page reload. Fine for a demo, not for real clients.

Do not scan systems you do not own or have written permission to test.

## Part 0 – Accounts and tools
GitHub, Vercel, Neon (neon.tech, free PostgreSQL) and Upstash (upstash.com, free Redis) accounts. Locally: Git, Python 3.12+, `pip`. Optional: a domain name (Layout A), and an SMTP provider (Brevo, Resend, Mailgun, Gmail app password…) for email.

## Part 1 – Put the code on GitHub
1. Create an empty repository, e.g. `bheeshma` (private is fine; GitHub Pages on private repos needs a paid plan, so use a public repo or a paid plan).
2. From the unzipped project folder:
```
git init && git add . && git commit -m "BHEESHMA"
git branch -M main
git remote add origin https://github.com/<user>/bheeshma.git
git push -u origin main
```
The `.gitignore` already excludes `.env`, `node_modules` and local data. Never commit secrets.

## Part 2 – Generate the secrets (keep them in a password manager)
```
python -c "import secrets; print(secrets.token_urlsafe(48))"                                  # JWT_SECRET
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"     # FIELD_ENCRYPTION_KEY (pip install cryptography)
python -c "import secrets; print(secrets.token_urlsafe(24))"                                  # password for the database app role
```
Losing `FIELD_ENCRYPTION_KEY` makes stored integration secrets unreadable; changing `JWT_SECRET` signs everyone out.

## Part 3 – Database (Neon)
1. Create a Neon project (any region near your Vercel region). Open **SQL Editor**.
2. Create the restricted application role **before migrating** (replace the password; `neondb_owner` is Neon's default owner, check yours under Roles):
```sql
CREATE ROLE bheeshma_app LOGIN PASSWORD 'APP_PASSWORD' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO bheeshma_app;
ALTER DEFAULT PRIVILEGES FOR ROLE neondb_owner IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO bheeshma_app;
ALTER DEFAULT PRIVILEGES FOR ROLE neondb_owner IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO bheeshma_app;
```
3. From **Connection details** copy two strings and rewrite the scheme to `postgresql+psycopg://`:
   - **Owner, direct** (no `-pooler` in the host): used once for migrations, never given to Vercel.
   - **App role, pooled** (host contains `-pooler`): `postgresql+psycopg://bheeshma_app:APP_PASSWORD@ep-xxxx-pooler.<region>.aws.neon.tech/neondb?sslmode=require`
4. Create the tables and the first Super Admin from your computer:
```
cd backend
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
export JWT_SECRET=...  FIELD_ENCRYPTION_KEY=...           # the values from Part 2 (Windows: set / $env:)
export DATABASE_URL="<OWNER direct string>"
alembic upgrade head
export BHEESHMA_ADMIN_EMAIL=you@example.com BHEESHMA_ADMIN_PASSWORD='a-long-unique-passphrase'
python -m app.db.seed
```
5. Verify: in the Neon SQL editor, `select rolsuper, rolbypassrls from pg_roles where rolname='bheeshma_app';` returns `f | f`, and `select count(*) from permissions;` is greater than 0.

## Part 4 – Redis (Upstash)
Create a Redis database, copy the **TLS** URL (`rediss://default:<password>@<host>:6379`). It holds login rate-limit counters and the worker's status. Without it the API still works (per-instance limits only, and the Scans page reports no worker).

## Part 5 – API on Vercel
1. Vercel → **Add New → Project** → import the GitHub repo.
2. **Root Directory: `backend`**. Framework preset: **Other**. Leave build/output settings empty.
3. **Environment Variables** (Production):

| Name | Value |
|---|---|
| `DATABASE_URL` | the **app role, pooled** string from Part 3 |
| `JWT_SECRET`, `FIELD_ENCRYPTION_KEY` | from Part 2 |
| `REDIS_URL` | from Part 4 |
| `DB_SERVERLESS` | `true` |
| `REPORT_STORAGE` | `db` |
| `UPLOADS_ENABLED` | `false` |
| `SCAN_WORKER_MODE` | `remote` |
| `COOKIE_SECURE` | `true` |
| `COOKIE_SAMESITE` | `strict` (Layout A) or `none` (Layout B) |
| `CORS_ORIGINS` | the frontend **origin only**: `https://<user>.github.io` or `https://app.example.com` (no path, no trailing slash) |
| `APP_BASE_URL` | the full frontend URL used in emails: `https://<user>.github.io/<repo>` or `https://app.example.com` |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | your mail provider (STARTTLS, usually port 587). Needed for invitations, verification and password reset. |
| `EVIDENCE_DIR`, `UPLOAD_DIR`, `REPORT_DIR` | `/tmp/bheeshma/evidence`, `/tmp/bheeshma/uploads`, `/tmp/bheeshma/reports` (Vercel's only writable path; contents are temporary) |

4. **Deploy.** Then open `https://<project>.vercel.app/api/v1/health` → `{"status":"ok"}`, and `/api/v1/docs` for the API docs.
5. Layout A only: Project → **Settings → Domains** → add `api.example.com` and create the DNS record Vercel shows.
6. If a function times out or fails to start, open **Deployments → the deployment → Logs**. Common causes: wrong `DATABASE_URL` scheme (must start `postgresql+psycopg://`), missing `JWT_SECRET` (≥ 32 characters), Root Directory not `backend`.

## Part 6 – Frontend on GitHub Pages
1. Repo → **Settings → Pages → Build and deployment → Source: GitHub Actions**.
2. Repo → **Settings → Secrets and variables → Actions → Variables** → add:
   - `VITE_API_URL` = the API origin (`https://<project>.vercel.app` or `https://api.example.com`)
   - `VITE_BASE` = `/<repo>/` for the default URL (leave unset: the workflow uses the repo name), or `/` for a custom domain.
3. Custom domain (Layout A): add a file `frontend/public/CNAME` containing `app.example.com`, set the DNS `CNAME` record to `<user>.github.io`, and enable **Enforce HTTPS** under Pages.
4. Push to `main` (or run **Actions → Deploy frontend to GitHub Pages → Run workflow**). When it finishes, the URL is shown in the run summary.
5. Open the site, sign in with the Super Admin from Part 3. If login says it cannot reach the API, check: `CORS_ORIGINS` exactly equals the page's origin; `VITE_API_URL` has no trailing slash; the API `/health` works.

## Part 7 – Scan worker (needed for any scanning)
Run on a machine you control that can reach the targets you are authorized to test (a cloud VM is typical):
```
git clone https://github.com/<user>/bheeshma.git && cd bheeshma
cp .env.worker.example .env.worker      # DATABASE_URL = app role (direct host is fine), REDIS_URL, JWT_SECRET and FIELD_ENCRYPTION_KEY identical to Vercel
docker compose -f docker-compose.worker.yml --env-file .env.worker up -d --build
docker compose -f docker-compose.worker.yml logs -f worker
```
Within about 10 seconds the Scans page lists the tools this worker really has. Super Admin → Monitoring shows the worker online. Anchor the audit log from this host every hour (`docker compose -f docker-compose.worker.yml run --rm worker anchor`, ship `/data/audit` off the machine).

## Part 8 – After going live (checklist)
1. Sign in as Super Admin, enrol MFA, then **delete `BHEESHMA_ADMIN_PASSWORD`** from your shell history/notes.
2. Super Admin → Configuration: review security limits; optionally enable AI (Gemini key + model).
3. Rotate: set Vercel env vars → **Redeploy**; secrets are never in Git.
4. Test sign-in on a second browser; try a wrong password 6 times to confirm lockout; confirm `https://<api>/api/v1/docs` is what you intend to expose (set nothing sensitive there; it only describes endpoints).
5. Back up Neon (point-in-time restore is built in on paid plans; otherwise `pg_dump` with the owner string on a schedule).

## Updating
Push to `main`: Vercel redeploys the API; the Pages workflow redeploys the frontend when `frontend/**` changes. Database changes: run `alembic upgrade head` (owner string) **before** or right after deploying the new API.

## Not verified here
The code paths this setup needs (cross-origin login and refresh, CORS, sub-path hosting with 404 fallback, database report storage, slim API install, remote worker status) are covered by automated tests and a local browser test. I could not deploy to Vercel, Neon, Upstash or GitHub Pages from the development environment, so the platform-specific steps above follow their documented behavior but were **not executed**. Expect to adjust names of buttons or fields, and run the Part 5 and 6 checks.
