# BHEESHMA user manual

BHEESHMA tests only systems a company owns and has authorized. Scans are non-destructive and run only inside an approved scope and time window.

## Roles
| Role | Typical work |
|---|---|
| Super Admin (platform) | Approves companies, sets plans and each company's permission ceiling, configures SMTP/scanners/AI, monitors the platform. Has no access to a company's findings. |
| Company Admin | Manages users, security policy and AI opt-in, assets, authorizations, reports. |
| Security Manager | Approves ownership and scan requests, generates, approves and releases reports (cannot approve their own). |
| Penetration Tester | Requests and runs scans on authorized assets, uploads source archives, triages findings, submits reports. |
| Security Analyst | Triages findings, tracks remediation, requests AI analysis. |
| Viewer / Client | Reads assets, reviewed findings and released reports. |
What each role can do is exactly the list of permissions in `docs/API.md`; a company's ceiling can only remove permissions.

## Getting started (Company Admin)
1. Register your company; wait for Super Admin approval (you get an email).
2. Sign in, enrol MFA, open **Company settings** to review the security policy (MFA requirement, scan rate, allowed methods, AI analysis opt-in).
3. **Team** → invite users with the least role they need.

## Assets and authorization
1. **Assets** → add a domain, URL, IP/CIDR or source archive target.
2. Verify ownership: DNS TXT record `_bheeshma-verify.<host>`, a file at `/.well-known/bheeshma-verification.txt`, or a manual attestation by an approver (audited). Until verified, nothing can be scanned.
3. **Scan authorizations** → request scope (hosts/ranges), methods and a window (max 30 days). A different person with `scan.approve` approves it; policy is checked again at approval.

## Scanning
**Scans** → choose an asset, approved authorization and methods → start. Progress updates automatically; cancel while queued/running. Raw tool output is stored as evidence. The page tells you plainly which tools are available on the server. If a tool (for example ZAP) is not configured, you see a configuration message instead of results.

## Findings
Findings come only from scanner output. Statuses: open → confirmed / false positive / accepted risk → in remediation → resolved. False positive and accepted risk need a note. Your triage is never overwritten by a later scan; a resolved finding that reappears is reopened. Viewers see only reviewed findings.

## AI analysis (optional)
Enabled by the Super Admin (key + model) **and** your company (Settings). On a finding with evidence, **Analyse with AI** produces an explanation, possible impact and remediation, each linked to evidence chips (E1, E2…). It is labelled *AI-generated, not verified*, cannot create findings or change severity, and is limited per company per day. Evidence text is sent to the AI provider when you use it.

## Reports
1. Manager/Admin: **Reports → New report** (optionally one asset; optionally include unreviewed findings). This freezes a snapshot.
2. Submit for review. A *different* person with `report.approve` approves (or returns it with a reason), then **Release**. Only released reports are visible to read-only users.
3. Download PDF, HTML or CSV. Documents show the current status in the header/footer.

## Audit and monitoring
Company Admins see the company audit log (**Audit log**). Super Admins see platform audit and monitoring (including audit-chain verification).

## When something does not work
- "Not configured" messages mean a Super Admin must add the integration; nothing is simulated.
- 404 on an item you expect usually means it belongs to another company or you lack access.
- Locked out: wait for the lockout period or ask your Company Admin to unlock; repeated failures are rate-limited.
