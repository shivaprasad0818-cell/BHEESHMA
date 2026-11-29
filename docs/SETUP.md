# BHEESHMA — Setup and Administration (through Stage 4)

## Requirements
Python 3.11+, Node 20+, PostgreSQL 15+ (SQLite works for local development and tests but has no row-level security), optional Redis.

## Backend
```bash
cd backend
pip install -r requirements.txt
cp ../.env.example ../.env       # then fill in the values below
set -a; . ../.env; set +a
python -m app.db.init_db         # tables, row-level security (PostgreSQL), roles and permissions
BHEESHMA_ADMIN_EMAIL=you@yourco.com BHEESHMA_ADMIN_PASSWORD='<12+ chars, 3 character types>' python -m app.db.seed
uvicorn app.main:app --port 8000 # interactive API docs: http://localhost:8000/api/v1/docs
```
Required: `DATABASE_URL`, `JWT_SECRET` (32+ chars), `FIELD_ENCRYPTION_KEY`, and `SMTP_*` (invitations, verification and password reset return a clear "not configured" error until set). Use a non-superuser database role, otherwise row-level security is bypassed; the Database tab in System Configuration warns if it is a superuser.

## Frontend
```bash
cd frontend
npm install
npm run dev        # http://localhost:5173, proxies /api to http://127.0.0.1:8000
npm run build      # static files in dist/ for a reverse proxy serving UI and /api on one origin
```
Same-origin is required because the refresh token is a `SameSite=Strict` HttpOnly cookie.

## First steps as Super Admin
1. Sign in; you land on `/admin`.
2. **System Configuration → Scanners / AI**: add the ZAP URL and key, and the Gemini key. "Tool readiness" shows what is actually installed or reachable.
3. **Companies → Register company**, or approve a self-registration. The first administrator gets an email invite.
4. Narrow a company's **permission ceiling** if needed; it applies immediately.

## Tests
```bash
cd backend && python -m pytest -q     # 144 tests
```

## Known limits
- Login rate limiting is in-memory per API process (Redis-backed in Stage 10).
- Deleting the newest audit row is not detectable by the hash chain alone (external anchoring in Stage 10).
- Only the Super Admin UI exists; other role dashboards arrive in Stage 5. Their users can sign in, manage MFA and sessions, and see their permissions.


## Tenant dashboards (Stage 5)
Sign in as a company user; you land on /company, /manager, /tester, /analyst or /client. Company Admins also get Team,
Company settings (plan usage, permission ceiling, scan safety policy) and Audit log. Tests: `pytest tests/test_dashboard.py`.


## Assets and scan authorization (Stage 6)
Managers and Company Admins register assets (Assets page), verify ownership (DNS TXT or HTTP file, or manual attestation for networks)
and approve scan authorizations. Verification needs outbound DNS/HTTP from the API host. Tests: `pytest tests/test_assets.py`.
Existing databases need two new columns: `assets.retired_at` and `scan_authorizations.decision_note` (Alembic migrations arrive in Stage 10).


## Scanning (Stage 7)
1. Install the tools on the worker host: `pip install -r backend/requirements.txt` (SSLyze, Bandit, Semgrep) and `apt install nmap`.
   OS fingerprinting additionally needs root or CAP_NET_RAW. ZAP is optional: run it separately and set its URL and API key in System Configuration.
2. Start the worker (one or more): `cd backend && python -m app.scanning.runner`. API and worker must share `DATABASE_URL`, `FIELD_ENCRYPTION_KEY`,
   `EVIDENCE_DIR` and `UPLOAD_DIR`.
3. Super Admin > System Configuration > Scanners shows which tools are installed and enabled. Scans for a method whose tool is missing are refused
   with the reason; nothing is simulated.
4. Tests: `pytest tests/test_scans.py tests/test_adapters.py` (tests that need a real tool are skipped when it is not installed).
Existing databases need new columns on `scan_jobs` (`methods`, `targets`, `params`) in addition to Stage 6's; Alembic comes in Stage 10.

## Stage 8 – AI analysis
1. Super Admin → System configuration → AI: enable, set the Gemini model id and API key, optionally the per-company daily limit.
2. Company Admin → Company settings → "Allow AI analysis of our findings" (off by default; sends finding evidence to the provider).
3. Open a finding with scanner evidence → "Analyse with AI". Test: `pytest tests/test_ai.py` (mocked provider).

## Stage 9 – Reports
Set `REPORT_DIR` (default `backend/data/reports`; back it up and keep it off public paths). Reports page: manager/admin creates a draft → tester/manager submits → a *different* approver approves → release makes it visible to viewers. Test: `pytest tests/test_reports.py`.

## Stage 10 – Deployment and verification
See `DEPLOYMENT.md` (Docker Compose), `SECURITY.md` (controls, self-scan, limits), `API.md` (generated), `USER_MANUAL.md`.
Migrations: `cd backend && alembic upgrade head` (dev can still use `python -m app.db.init_db`). Regenerate API docs: `python backend/scripts/gen_api_docs.py`.

## Guides
`USAGE_GUIDE.md` (step-by-step procedure), `HOSTING_VERCEL_GITHUB.md` (API on Vercel, frontend on GitHub Pages, worker on your own machine), `DEPLOYMENT.md` (all-in-one Docker Compose).
