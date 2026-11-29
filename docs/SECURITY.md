# Security notes

## Controls implemented
- **Authentication:** Argon2id, JWT access token held in memory only, rotating refresh cookie (HttpOnly, SameSite=Strict) with reuse detection, TOTP MFA (mandatory for privileged roles/policy), lockout, per-IP rate limits (Redis-shared), no default credentials: the first Super Admin comes from environment variables.
- **Authorization:** six roles, 29 action-level permissions, deny by default, role ∩ company ceiling evaluated live; `tests/test_route_coverage.py` fails the build if an endpoint is added without authentication or a permission.
- **Tenant isolation:** company id comes from the token; every query is filtered in the backend; cross-tenant objects return 404; PostgreSQL row-level security as defence in depth (tested with a non-superuser role; the whole suite also passes under it).
- **Scan safety:** asset ownership verification, approved scan authorizations with time windows, separation of duties, allowed methods only (no exploitation, DoS, credential attacks), rate limits, scope guard checked at creation and again in the worker, SSRF-safe resolution (loopback/link-local/metadata/private refused for external assets), tools run with a minimal environment.
- **Evidence and AI:** findings come only from tool output; evidence stored with SHA-256; AI output is labelled "AI-generated, not verified", must cite evidence ids, and ungrounded statements are discarded; the model can neither add findings nor change severity.
- **Reports:** hashed snapshots, integrity-checked on download, approval workflow with separation of duties, CSV/HTML output neutralised.
- **Audit:** hash-chained, append-only for the application DB role, optional external anchors, no secrets or finding content in audit details.
- **Secrets:** runtime secrets encrypted with Fernet and never returned by the API; missing integrations return a configuration message instead of fake data.
- **Transport/headers:** nginx sends CSP, nosniff, frame-deny, no-referrer; API responses `Cache-Control: no-store`.

## Self-scan results (date of Stage 10)
- **Bandit** on `backend/app`: no High/Medium findings remain. Deliberate cases are annotated with justification (`verify=False` in the scanner's HTTP fingerprint client, which must talk to targets with bad certificates; OAuth `"bearer"` label; import-time assert). Remaining Low items: subprocess use with argument lists and no shell (by design), two best-effort `try/except: pass` cleanups.
- **pip-audit:** advisories exist for `cryptography` 46.0.7 (PKCS7 decrypt, X.509 chain validation edge cases, bundled OpenSSL), and for `mcp`, `opentelemetry-api` and `wcmatch`, which arrive as dependencies of the Semgrep tool, not of BHEESHMA's own code. BHEESHMA uses `cryptography` only for Fernet, not PKCS7 or certificate-chain validation. Upgrading `cryptography` beyond 46 is blocked by SSLyze (`cryptography<47`); revisit when SSLyze allows it. Re-run `pip-audit -r backend/requirements.txt` before every release.
- **npm audit:** `react-router-dom` upgraded to v7 (fixing the open-redirect and SSR-hydration advisories); `npm audit --omit=dev` reports 0 vulnerabilities. Re-run before each release.

## Known limitations
- Split hosting (Vercel + GitHub Pages) was verified locally and by tests, not deployed to those platforms; on different sites the cookie is third-party (`SameSite=None`) and Safari blocks it. Use one shared domain. Scans need a separate worker; Vercel cannot run them.
- Docker images were not built or run in the development environment (see DEPLOYMENT.md).
- ZAP integration is tested only against a mocked API; Gemini only against a mocked transport. Scapy is not used. `web_active_safe` and `dependency_check` are reported as unavailable.
- Grounding of AI output is lexical (ids, CVEs, IPs, URLs); a cited statement can still misread its evidence, hence the label and analyst review.
- No SSO/SAML, no email notifications for report workflow, no evidence download or retention cleanup, no digital signature on reports beyond the content hash, PDF uses Helvetica (Latin text only).
- Anchors protect against tail truncation only if shipped off-host. A database superuser can still destroy data; backups and access control on the DB remain essential.
- Front-end is code-split (initial JS ~197 kB; the charting library loads only with dashboard pages).

## Test matrix
`pytest` (SQLite, default) · `TEST_DATABASE_URL=postgresql+psycopg://…` (PostgreSQL) · `TEST_DATABASE_URL=<restricted role> TEST_RLS_DDL_URL=<owner>` (RLS enforced for every test) · `TEST_PG_ADMIN_URL=… pytest tests/test_rls_pg.py` · `TEST_REDIS_URL=redis://… pytest tests/test_ratelimit_redis.py`.
