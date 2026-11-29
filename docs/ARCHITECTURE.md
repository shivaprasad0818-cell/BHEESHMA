# BHEESHMA — Architecture (Stage 1)

AI-Powered Automated Penetration Testing and Vulnerability Assessment Platform.
Multi-tenant, authorization-first, non-destructive by default.

## 1. Design principles

1. **Deny by default.** Every endpoint declares a required permission; no declaration = 403.
2. **Tenant isolation in the backend.** Every tenant-owned table carries `organization_id`. All queries go through a tenant-scoped repository that injects the caller's `organization_id` from the verified JWT, never from request input. PostgreSQL Row-Level Security is the second line of defence.
3. **No scan without authorization.** A scan job can only be created against an asset with `authorization_status = verified` and an `approved` scan_authorization whose scope, time window, methods and rate limits cover the request. The worker re-validates before every tool invocation.
4. **Safe scanning.** Allowed scanner profiles are a closed allowlist (discovery, service detection, passive/baseline ZAP, TLS audit, static analysis). No exploitation, DoS, credential attacks, persistence.
5. **AI never invents findings.** Every AI output row stores `evidence_ids`; anything without linked evidence is rejected at write time. UI labels: *Verified finding* (scanner-originated) vs *AI assessment* (derived).
6. **Tamper-resistant audit.** Append-only `audit_logs` with a per-row SHA-256 hash chain; DB role used by the app has INSERT/SELECT only.

## 2. System architecture

```
 React SPA (role dashboards)
        │ HTTPS, JWT (access 15 min) + refresh cookie (HttpOnly, rotating)
        ▼
 FastAPI API ── AuthN → Tenant context → RBAC (permission check) → Service layer
        │                                                     │
        │                                         PostgreSQL (RLS, SQLAlchemy)
        ▼
 Redis ── Celery/RQ queue ──► Scan workers (isolated container)
                                  ├─ Nmap, Scapy (network)
                                  ├─ OWASP ZAP daemon (web, API)
                                  ├─ SSLyze (TLS)
                                  ├─ Bandit, Semgrep (source)
                                  └─ Scope Guard (pre-flight + per-request check)
        ▼
 AI engine (Gemini, optional) ── evidence-linked analysis only
 Reporting (ReportLab / Jinja2 HTML / CSV) ── tenant-checked downloads
```

Backend choice: **FastAPI** (typed schemas, async I/O for long scans, auto OpenAPI docs).

## 3. Entity relationships

```mermaid
erDiagram
  organizations ||--o{ users : has
  organizations ||--o{ assets : owns
  organizations ||--o{ scan_authorizations : approves
  organizations ||--o{ scan_jobs : runs
  organizations ||--o{ reports : owns
  organizations ||--o| subscriptions : has
  organizations ||--o{ audit_logs : scoped
  users ||--o{ user_roles : assigned
  roles ||--o{ user_roles : grants
  roles ||--o{ role_permissions : contains
  permissions ||--o{ role_permissions : in
  users ||--o{ sessions : opens
  users ||--o{ notifications : receives
  assets ||--o{ scan_authorizations : covered_by
  scan_authorizations ||--o{ scan_jobs : permits
  assets ||--o{ scan_jobs : target
  scan_jobs ||--o{ scan_results : produces
  scan_results ||--o{ vulnerabilities : yields
  assets ||--o{ vulnerabilities : affected
  vulnerabilities ||--o{ vulnerability_evidence : proven_by
  vulnerabilities ||--o{ remediation_tasks : tracked_by
  scan_jobs ||--o{ reports : summarised_in
```

`roles` may be global (`organization_id` NULL, system roles) or organization-specific.
`user_roles` also carries `organization_id`; a unique constraint and a trigger ensure a user's role assignments match their organization (Super Admin is the only cross-tenant account).

## 4. Role–permission matrix

Legend: ● granted, ○ not granted. Super Admin sets the **permission ceiling** per role; a Company Admin may assign only roles whose permissions are within the ceiling and never a role at or above their own level.

| Permission | Super Admin | Company Admin | Security Manager | Pen Tester | Analyst | Viewer |
|---|---|---|---|---|---|---|
| company.create / update / suspend | ● | ○ | ○ | ○ | ○ | ○ |
| company.view | ● | ● (own) | ○ | ○ | ○ | ○ |
| subscription.manage | ● | ○ | ○ | ○ | ○ | ○ |
| platform.config | ● | ○ | ○ | ○ | ○ | ○ |
| user.create / update | ● | ● | ○ | ○ | ○ | ○ |
| user.assign_role | ● | ● (ceiling) | ○ | ○ | ○ | ○ |
| policy.manage | ● | ● | ○ | ○ | ○ | ○ |
| asset.create / update | ● | ● | ● | ○ | ○ | ○ |
| asset.view | ● | ● | ● | ● (assigned) | ● | ● (authorized) |
| scan.create (request) | ● | ● | ● | ● | ○ | ○ |
| scan.approve | ● | ● | ● | ○ | ○ | ○ |
| scan.execute | ● | ○ | ● | ● | ○ | ○ |
| scan.cancel | ● | ● | ● | ● (own) | ○ | ○ |
| vulnerability.view | ● | ● | ● | ● | ● | ● (approved) |
| vulnerability.update | ● | ○ | ● | ● | ● (classify) | ○ |
| evidence.upload | ● | ○ | ● | ● | ○ | ○ |
| remediation.manage | ● | ● | ● | ○ | ● (recommend) | ○ |
| ai.analyze | ● | ● | ● | ● | ● | ○ |
| report.generate | ● | ● | ● | ○ | ○ | ○ |
| report.submit | ● | ○ | ○ | ● | ○ | ○ |
| report.approve | ● | ● | ● | ○ | ○ | ○ |
| report.download | ● | ● | ● | ● | ● | ● (approved) |
| audit.view | ● (all) | ● (own org) | ○ | ○ | ○ | ○ |

Escalation guards (enforced in `RoleService.assign`):
- Assigner level < target role level (Super Admin 0, Company Admin 1, … Viewer 5).
- Target role's permissions ⊆ organization ceiling ⊆ Super Admin-defined ceiling.
- Users cannot modify their own roles or permissions.
- Last Company Admin of an org cannot be removed.

## 5. Scan authorization flow

1. Company Admin/Manager registers asset (domain/IP) → verification (DNS TXT token, file token, or signed authorization document upload).
2. Tester files a scan request: asset, profile, methods, time window, rate limit.
3. Manager/Admin approves → `scan_authorizations` row (immutable once approved; revisions create new rows).
4. Worker pre-flight: asset verified, authorization approved, inside time window, targets ⊆ authorized CIDRs/domains (resolved IPs re-checked to block DNS rebinding), subscription quota available.
5. Execution under per-job timeout, rate limiter, cancellation flag polled by workers; each tool call logged to `scan_results.raw_log`.
6. Findings normalised → `vulnerabilities` + `vulnerability_evidence` (tool, raw output hash, timestamp).

## 6. Folder structure

```
bheeshma/
├── docker-compose.yml
├── .env.example
├── docs/                  ARCHITECTURE.md, API.md, USER_MANUAL.md, SETUP.md
├── backend/
│   ├── requirements.txt
│   ├── alembic/           migrations
│   ├── app/
│   │   ├── main.py
│   │   ├── core/          config, security (Argon2, JWT), tenancy, rate limits
│   │   ├── db/            session, base, RLS setup, seed
│   │   ├── models/        SQLAlchemy models
│   │   ├── schemas/       Pydantic
│   │   ├── auth/          register, login, MFA, reset, sessions, lockout
│   │   ├── authz/         permissions catalog, RBAC deps, escalation guards
│   │   ├── companies/     tenant + subscription management
│   │   ├── users/
│   │   ├── assets/        incl. ownership verification
│   │   ├── scans/         authorization, scope guard, job lifecycle
│   │   ├── scanners/      nmap, zap, sslyze, bandit, semgrep, scapy, recon adapters
│   │   ├── ai/            Gemini client, evidence-linked analyzer
│   │   ├── vulns/         lifecycle, CVE/CVSS normalisation
│   │   ├── reports/       ReportLab, HTML, CSV
│   │   ├── audit/         hash-chained logger
│   │   ├── api/v1/        routers
│   │   └── workers/       Celery tasks
│   └── tests/             auth, rbac, tenant isolation, escalation, scanners, reports, audit
└── frontend/
    ├── package.json
    └── src/
        ├── api/ auth/ components/ theme/
        └── dashboards/    superadmin, companyadmin, manager, tester, analyst, viewer
```

## 7. Stage plan

| Stage | Scope | Status |
|---|---|---|
| 1 | Architecture, DB design | done |
| 2 | Authentication + RBAC | done |
| 3 | Multi-tenant company management | done |
| 4 | Super Admin panel (API + React UI) | done |
| 5 | Company dashboards | next |
| 6 | Asset management | |
| 7 | Scanner integrations | |
| 8 | AI analysis | |
| 9 | Reporting | |
| 10 | Security testing, deployment | |

## 8. Additions after Stage 1

- **19th table `system_settings`**: platform configuration by category (security, api, scanner, ai, plans). API keys inside are Fernet-encrypted and never returned.
- **Soft-deleted companies**: `OrgStatus.deleted`; findings, reports and audit rows are retained.
- **Permission `user.view`** and platform-only **`company.delete`** added to the catalog.
- **Runtime config** (`app/core/runtime_config.py`) feeds lockout thresholds, password minimum length, login rate limit and plan limits.
- **Monitoring** derives alerts (credential stuffing, brute force, token reuse, authz probing, new login location) from the audit trail; worker status reads Redis heartbeats and says plainly when Redis is not configured.


## 9. Stage 5 - company dashboards (done)

- `GET /api/v1/dashboard`: one endpoint, tenant-scoped, sections included only if the caller holds the guarding permission
  (company, vulnerabilities, scans, pending_authorizations, assets, remediation, reports, team, activity). Platform accounts get 404.
- Role rules: Viewer sees only reviewed findings (confirmed, in remediation, resolved, accepted risk) and approved/released reports;
  Penetration Tester sees only scans they created; Manager/Admin see company scans.
- Frontend: shared `UserManager` (platform or company mode; assignable roles computed from level and company ceiling, server enforces),
  shared `AuditLog` (verify button only for platform), pages under `pages/company/` (Dashboard, Team, Settings, Audit).
  Navigation and route guards are permission-based; no links to unbuilt features.
- Not yet built: assets, scans, findings and report pages (Stages 6-9). Dashboard counts show zero until those exist.


## 10. Stage 6 - assets and scan authorization (done)

Flow: register asset -> prove ownership -> request scan authorization -> a *different* approver approves -> (Stage 7) scan runs.

- Targets are normalized and validated in `app/core/targets.py`. Loopback, link-local, multicast, reserved and cloud-metadata
  addresses are always refused; private ranges only for `internal_network` assets (CIDR no larger than /16); URLs may not carry credentials.
  Asset type and target are immutable (ownership was proven for them); retire and re-register instead.
- Ownership proof (`app/assets/verification.py`): DNS TXT at `_bheeshma-verify.<host>` or an HTTP file at
  `/.well-known/bheeshma-verification.txt`. The HTTP check resolves the host, refuses any non-public address, and connects to the vetted IP
  (no redirects) so it cannot be used for SSRF or rebinding. Networks and bare IPs use manual attestation by an approver against a document reference.
  The token is deleted once verified. Revoking verification or retiring an asset cancels open authorizations; restoring requires verifying again.
- Authorization rules: asset verified; methods within the closed safe list and the company policy; rate within policy; window at most 30 days;
  every authorized range inside the asset's scope (subdomains allowed for a verified domain). A requester cannot approve their own request
  (the blocked attempt is audited). Policy is re-checked at approval. Approvers can withdraw any open authorization (kill switch).
- `authorization_usable(authz, asset)` in `app/assets/service.py` is the single gate Stage 7 workers must call before every scan.
- Testers see only their own requests; managers and admins see all in the company. Other companies get 404.


## 11. Stage 7 - scanning (done)

Flow: approved authorization -> `POST /scans` (scope guard) -> job `queued` in the database -> worker claims it (`python -m app.scanning.runner`),
re-runs the scope guard, runs adapters, stores raw output as evidence, upserts findings -> job `completed`/`failed`/`timed_out`/`cancelled`.

- **Queue:** the database, not Celery. Workers claim jobs with row locks (`FOR UPDATE SKIP LOCKED` on PostgreSQL), so a job runs once and
  survives restarts. Redis is used only for worker heartbeats; queue depth in Monitoring is the count of queued jobs. A reaper marks jobs
  whose worker vanished as timed out.
- **Scope guard** (`app/scanning/guard.py`, runs at creation *and* in the worker): asset verified and not retired; authorization approved and inside its
  window; every method in the closed allowlist, in the authorization and in company policy; rate within policy; every target inside the authorized
  ranges (subdomain-aware, CIDR containment); every address a name resolves to is public (or an authorized internal network). Loopback, link-local,
  cloud-metadata and private addresses are refused for non-internal assets, and all addresses of a name must pass (DNS rebinding). Scanners connect to the
  vetted IP, not the name. Scans stop at the earlier of their timeout and the authorization window; one active scan per asset.
- **Adapters** (`app/scanning/adapters/`): Nmap (TCP connect, no NSE scripts, `--max-rate` = authorized rate, targets after `--`), SSLyze (protocols, ciphers,
  certificate), DNS (records, SPF/DMARC, wildcard-safe subdomain brute force), HTTP fingerprint (technology and security headers, GET only, no redirects,
  cookie values never stored), ZAP (spider + passive rules through the REST API; context per job, cleaned up afterwards, web jobs never overlap), static analysis
  (Bandit + Semgrep with bundled offline rules on an uploaded zip, extracted defensively, deleted after the scan, secrets masked in evidence).
  Not implemented and reported as unavailable: `web_active_safe`, `dependency_check`. Scapy is not used.
- **Findings** come only from tool output: severity is the tool's rating or a documented rule, every finding carries its evidence, rows are de-duplicated by
  fingerprint per asset, a human triage decision is never overwritten, a resolved finding that reappears is reopened. Raw output is stored outside the
  database (`EVIDENCE_DIR`) and its SHA-256 is recorded. Tools run without the platform's environment variables.
- **Findings API/UI:** list, evidence, triage transitions (analyst/tester/manager/admin); viewers see only reviewed findings.

## 12. Stage 8 – AI vulnerability analysis

**Principle:** the AI explains scanner evidence; it never produces findings. Output is stored in `Vulnerability.ai_assessment`, labelled
"AI-generated, not verified", and every statement is linked to numbered evidence (E1..En).

- **Gates (all must pass):** Super Admin enables AI + model + Gemini key (runtime config, key encrypted); the company opts in
  (`ai_analysis_enabled` in its security policy, default off); the user holds `ai.analyze`; per-company daily quota (`daily_org_quota`).
  Failures return honest messages (409 disabled / not opted in, 503 key missing, 429 quota, 502 provider problem). No fake output is ever produced.
- **Input:** finding title/severity/description plus `scanner_output` and `request_response` evidence only (max 8 items × 4000 chars). Human notes are not sent. Evidence is declared untrusted in the system prompt.
- **Validation (`app/ai/analyzer.py`):** strict JSON schema; evidence ids must exist; summary/impact need citations; statements containing CVE ids, IPs or URLs not present in the input are dropped; if nothing grounded remains the result is rejected. The model has no field for new findings or severity (a labelled "suggested priority" is the only judgement and never changes the stored severity).
- **Caching:** identical input (SHA-256) returns the stored analysis without a provider call or quota use unless `force=true`.
- **Audit:** `ai.analysis_completed|failed|rejected` (no content, only counts/reasons).
- **Limits:** grounding checks are lexical, not semantic – a cited statement can still misread the evidence, hence the label and analyst review. Live Gemini calls were tested only against a mock transport in this sandbox.
- **API:** `GET /ai/status`, `POST /vulnerabilities/{id}/analyze[?force=true]`, `ai_assessment` in `GET /vulnerabilities/{id}`.

## 13. Stage 9 – Reporting

- **Snapshot:** creating a report freezes the matching findings (non-false-positive; reviewed-only unless `include_unreviewed`), evidence excerpts (not human notes) and any stored AI assessment (labelled not verified) into a JSON file under `REPORT_DIR/<org>/<id>.json`; its SHA-256 is stored on the report and checked on every read/download (mismatch → 500 + `report.integrity_failure` audit).
- **Renderers (`app/reports/build.py`):** HTML (escaped, `Content-Security-Policy: sandbox`, attachment), PDF (ReportLab, status footer), CSV (formula-injection neutralised). Rendered on download so the banner always shows the current workflow status.
- **Workflow:** draft → submitted → approved → released. Submit: `report.submit` or `report.generate`. Approve: `report.approve` and not the generator/submitter (separation of duties). Reject (note required) returns to draft. Release: `report.approve`. Drafts only can be deleted.
- **Visibility:** roles without generate/submit/approve see only released reports; cross-tenant → 404. Every transition and download is audited.
- **API:** `POST/GET /reports`, `GET /reports/{id}`, `POST /reports/{id}/{submit|approve|reject|release}`, `DELETE /reports/{id}`, `GET /reports/{id}/download?format=pdf|html|csv`.
- **Limits:** PDF uses Helvetica (non-Latin text will not render); 500-finding cap per report (flagged when truncated); no scheduled/emailed reports; no digital signature beyond the content hash.

## 14. Stage 10 – Hardening and deployment

- **Migrations:** `backend/migrations` (Alembic): `0001` schema, `0002` row-level security + append-only audit grant. `MIGRATION_DATABASE_URL` lets migrations run as the schema owner while the app uses the restricted role.
- **Database roles:** owner (migrations, seed; only the one-shot `migrate` container knows it) and `bheeshma_app` (no superuser, no BYPASSRLS, cannot UPDATE/DELETE the audit log).
- **Rate limiting:** Redis fixed-window counters shared by all workers; falls back to per-process limits (logged) if Redis is absent or down.
- **Audit anchoring:** `python -m app.audit.anchor [--verify]`, `GET /audit/verify` checks chain + anchors.
- **Client IP:** only a valid IP is used/stored (malformed proxy headers no longer break audited requests).
- **Deny-by-default test:** `tests/test_route_coverage.py`; endpoint/permission table generated into `docs/API.md`.
- **Deployment:** `docker-compose.yml`, `backend/Dockerfile`, `frontend/Dockerfile` + `nginx.conf`, `deploy/postgres-init.sh`; see DEPLOYMENT.md and SECURITY.md.
