# BHEESHMA step-by-step usage procedure

A complete walk-through from the first sign-in to a released report. Who does each step is shown in brackets. For role details see `USER_MANUAL.md`; for installation see `DEPLOYMENT.md` or `HOSTING_VERCEL_GITHUB.md`.

**Ground rules.** Only test systems your company owns or has written permission to test. BHEESHMA enforces this: nothing is scanned until ownership is verified and a scan authorization is approved by a second person. Scans are non-destructive (no exploitation, no denial of service, no credential attacks).

## Phase 1 – Platform set-up [Super Admin]
1. Open the site and sign in with the Super Admin account created at install time.
2. **My account:** enrol MFA (add the secret / `otpauth` link to an authenticator app, then confirm with a 6-digit code).
3. Make sure email works: SMTP is set with the `SMTP_*` environment variables on the API, not in the UI. Invitations, verification and password reset depend on it.
4. **Configuration:** in *Scanner configuration* enable the tools you use (for OWASP ZAP, enter its URL and API key); *Tool readiness* shows what is actually available. In *AI configuration* (optional) enable AI, set the Gemini model and paste the API key. If a key is missing the application says so; it never fakes results.
5. **Configuration → Subscription plans:** review the plans and limits companies will receive.
6. **Monitoring:** confirm the database, Redis and at least one scan worker show as online. If no worker is online, no scan can run.

## Phase 2 – Onboard a company
7. [Company] open **Register company**, fill in the company and first Company Admin details, verify the email address from the message you receive.
8. [Super Admin] **Companies:** open the pending company, review, choose the plan, set the **permission ceiling** (the most the company can ever grant), and **Approve**. (Reject needs a reason.) The company admin is notified.
9. [Company Admin] sign in, enrol MFA (**My account**), and open **Company settings:** review the security policy: required MFA, scan rate limit, allowed scan methods, and whether the company allows **AI analysis** (off by default; it sends finding evidence to the AI provider when used).
10. [Company Admin] **Team → Invite team member:** invite colleagues with the least role they need (Security Manager, Penetration Tester, Security Analyst, Viewer). Invitees get an email, set a password and enrol MFA.

## Phase 3 – Register and verify an asset
11. [Security Manager / Admin] **Assets → Add asset:** choose the type (domain, URL, IP address, CIDR range, or source archive) and enter the target. The target is validated and normalized; private or loopback addresses are refused unless the asset is explicitly marked internal.
12. Open the asset and use the ownership verification options:
    - **DNS:** create the TXT record `_bheeshma-verify.<your-host>` with the token shown, then click **Verify**.
    - **HTTP file:** publish the token at `/.well-known/bheeshma-verification.txt` on the site, then **Verify**.
    - **Manual attestation:** an approver confirms ownership with a written note (audited).
13. The asset becomes **Verified**. Target and type cannot be changed afterwards; to change them, retire the asset and add a new one.

## Phase 4 – Authorize a scan (two people)
14. [Penetration Tester] **Scan authorizations → Request:** pick the asset, the in-scope hosts/ranges, the allowed methods and a time window (maximum 30 days), with a reason.
15. [Security Manager / Admin, a **different person**] review and **Approve** (or reject with a note). The company policy is checked again at approval.
16. The authorization shows as **Approved** and is usable only inside its window and scope.

## Phase 5 – Run a scan
17. [Penetration Tester] **Scans → New scan:** choose the asset, the approved authorization and the methods (for example port scan, service detection, TLS audit, DNS enumeration, technology fingerprinting, passive web baseline). Methods that are unavailable show the reason (for example, tool not installed or ZAP not configured).
18. **Start.** The scan is queued and picked up by a worker. The page refreshes by itself; you can **Cancel** while it is queued or running. The scope guard checks the target again inside the worker, so a changed DNS answer pointing elsewhere is refused.
19. When it finishes, open the scan to see per-tool results and status. Raw tool output is stored as evidence with a SHA-256 hash.
20. Source-code scan (when enabled on your deployment): upload a `.zip` of the code, then run static analysis (Bandit, Semgrep). Secrets found in code are masked in stored evidence.

## Phase 6 – Review findings
21. [Security Analyst / Tester / Manager] **Findings:** filter by severity, status or asset; open a finding to read its description, CWE/CVE data from the scanner and the evidence.
22. Triage with **Update status**: *confirmed*, *false positive* or *accepted risk* (both need a note), then *in remediation* and *resolved*. Your decisions are never overwritten by later scans; a resolved finding that reappears is reopened.
23. **Analyse with AI (optional):** if the platform and your company enabled it, the AI explains the finding using only the stored evidence. The result is labelled *AI-generated, not verified*; click the evidence chips (E1, E2…) to jump to the supporting evidence. Statements that are not backed by evidence are discarded. It never creates findings or changes severity. Treat it as a reading aid.
24. Move findings to *in remediation* while they are being fixed; re-scan after fixing and confirm the finding no longer appears, then mark it *resolved*.

## Phase 7 – Report
25. [Security Manager / Admin] **Reports → New report:** give a title, optionally limit to one asset, and decide whether to include unreviewed findings. A frozen snapshot is created (false positives are never included).
26. Open the draft, check the findings, and **Submit for review** (a Penetration Tester can submit too).
27. [A **different** approver] **Approve**, or **Return to draft** with a reason. Then **Release to client**.
28. [Viewer / Client] sees only released reports under **Reports**. Anyone with access can **download PDF, HTML or CSV**. Downloads are audited, and the document header shows the current status (Draft/Submitted/Approved/Released).

## Phase 8 – Ongoing
29. [Company Admin] **Audit log:** review who did what (logins, scans, approvals, reports, AI use). Entries cannot be edited.
30. [Super Admin] **Audit log → Verify chain integrity** (or `python -m app.audit.anchor --verify`) checks the log's integrity; schedule `python -m app.audit.anchor` hourly and keep the anchor file off the server.
31. [Everyone] sign out when finished; sessions expire automatically, and password changes or admin actions can revoke sessions.

## Quick troubleshooting
| Symptom | Cause / fix |
|---|---|
| "No scan worker is online" | Start the worker (see deployment guide) and check Redis and database settings. |
| Method greyed out with a reason | The tool is missing or not configured on the worker; install it or configure it as the message says. |
| Cannot start a scan | Asset not verified, authorization not approved, outside the time window, or target outside the approved scope. |
| 404 on something you expect | It belongs to another company, or your role lacks access. |
| Locked out | Wait for the lockout period; a Company Admin can unlock the account. |
| Login works but you are signed out on refresh (hosted setup) | Frontend and API are on different sites and the browser blocks the cookie: use one shared domain (see hosting guide, Layout A). |
