from datetime import timedelta

import pytest

from app.authz.permissions import DEFAULT_TENANT_CEILING
from app.core.security import utcnow
from app.core.scan_policy import SAFE_SCAN_METHODS
from app.models.models import (
    Asset, AssetType, RemediationTask, Report, ReportStatus, ScanAuthorization, ScanJob, ScanStatus,
    Severity, VulnStatus, Vulnerability,
)

API = "/api/v1"

SECTIONS = {
    "company_admin": {"company", "vulnerabilities", "scans", "pending_authorizations", "assets", "remediation",
                      "reports", "team", "activity"},
    "security_manager": {"vulnerabilities", "scans", "pending_authorizations", "assets", "remediation", "reports"},
    "penetration_tester": {"vulnerabilities", "scans", "assets", "remediation", "reports"},
    "security_analyst": {"vulnerabilities", "assets", "remediation", "reports"},
    "viewer": {"vulnerabilities", "assets", "remediation", "reports"},
}


def _seed_org(db, org, owner, other):
    """Assets, findings, scans (one by `owner`, one by `other`), remediation and reports for one company."""
    asset = Asset(organization_id=org.id, name="web", asset_type=AssetType.domain, target=f"app.{org.name.lower()}.example.com", criticality=5)
    db.add(asset); db.flush()
    authz = ScanAuthorization(organization_id=org.id, asset_id=asset.id, requested_by=owner.id, authorized_ranges=["x"],
                              allowed_methods=["port_scan"], window_start=utcnow(), window_end=utcnow(),
                              status=ScanStatus.requested)
    db.add(authz); db.flush()
    for user, status in ((owner, ScanStatus.completed), (other, ScanStatus.running)):
        db.add(ScanJob(organization_id=org.id, asset_id=asset.id, authorization_id=authz.id, created_by=user.id,
                       module="network", profile="safe", status=status))
    specs = [(Severity.critical, VulnStatus.open), (Severity.critical, VulnStatus.confirmed), (Severity.high, VulnStatus.in_remediation),
             (Severity.medium, VulnStatus.resolved), (Severity.low, VulnStatus.false_positive), (Severity.high, VulnStatus.open)]
    vulns = []
    for i, (sev, st) in enumerate(specs):
        v = Vulnerability(organization_id=org.id, asset_id=asset.id, title=f"v{i}", description="d", severity=sev,
                          status=st, fingerprint=f"{org.name}-{i}")
        db.add(v); vulns.append(v)
    db.flush()
    db.add(RemediationTask(organization_id=org.id, vulnerability_id=vulns[1].id, title="patch", status="open",
                           due_date=utcnow() - timedelta(days=2)))
    db.add(RemediationTask(organization_id=org.id, vulnerability_id=vulns[3].id, title="done", status="done"))
    for st in (ReportStatus.draft, ReportStatus.approved, ReportStatus.released):
        db.add(Report(organization_id=org.id, title=f"r-{st.value}", status=st, generated_by=owner.id))
    db.commit()


@pytest.fixture
def world(db, make_org, make_user):
    a, b = make_org("Alpha"), make_org("Bravo")
    users = {r: make_user(a, r, f"{r}@alpha.example.com") for r in SECTIONS}
    users["bravo_admin"] = make_user(b, "company_admin", "admin@bravo.example.com")
    _seed_org(db, a, users["penetration_tester"], users["security_manager"])
    _seed_org(db, b, users["bravo_admin"], users["bravo_admin"])  # Bravo has data too; Alpha must never see it
    return {"a": a, "b": b, **users}


def _get(client, auth, email):
    r = client.get(f"{API}/dashboard", headers=auth(email))
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.parametrize("role", list(SECTIONS))
def test_sections_match_permissions(client, auth, world, role):
    body = _get(client, auth, f"{role}@alpha.example.com")
    assert body["role"] == role and set(body["sections"]) == SECTIONS[role]


def test_requires_authentication_and_rejects_platform_accounts(client, auth, super_admin):
    assert client.get(f"{API}/dashboard").status_code == 401
    assert client.get(f"{API}/dashboard", headers=auth("root@bheeshma.example.com")).status_code == 404


def test_counts_never_include_another_company(client, auth, world):
    auth("admin@bravo.example.com")  # Bravo activity exists before Alpha looks
    s = _get(client, auth, "company_admin@alpha.example.com")["sections"]
    assert s["vulnerabilities"]["total"] == 6  # Alpha's six, not twelve
    assert s["assets"]["total"] == 1 and s["scans"]["by_status"]["completed"] == 1
    assert s["team"]["total"] == 5 and s["reports"]["by_status"]["draft"] == 1
    assert s["activity"] and "Admin" not in {a["actor"] for a in s["activity"]}  # "Admin" is Bravo's administrator
    bravo = _get(client, auth, "admin@bravo.example.com")["sections"]
    assert bravo["company"]["name"] == "Bravo" and bravo["team"]["total"] == 1


def test_vulnerability_breakdown_and_attention(client, auth, world):
    v = _get(client, auth, "security_manager@alpha.example.com")["sections"]["vulnerabilities"]
    assert v["by_severity"] == {"critical": 2, "high": 2, "medium": 1, "low": 1, "info": 0}
    assert v["by_status"]["open"] == 2 and v["awaiting_triage"] == 2 and v["reviewed_only"] is False
    assert v["needs_attention"] == 4  # critical+high that are open, confirmed or in remediation


def test_viewer_sees_reviewed_findings_only(client, auth, world):
    v = _get(client, auth, "viewer@alpha.example.com")["sections"]["vulnerabilities"]
    assert v["reviewed_only"] is True and v["total"] == 3          # confirmed, in_remediation, resolved
    assert "open" not in v["by_status"] and "false_positive" not in v["by_status"]
    assert v["awaiting_triage"] == 0 and v["by_severity"]["low"] == 0  # the false positive is hidden
    analyst = _get(client, auth, "security_analyst@alpha.example.com")["sections"]["vulnerabilities"]
    assert analyst["total"] == 6 and analyst["reviewed_only"] is False


def test_tester_sees_only_own_scans_manager_sees_company(client, auth, world):
    tester = _get(client, auth, "penetration_tester@alpha.example.com")["sections"]["scans"]
    assert tester["scope"] == "mine" and tester["by_status"]["completed"] == 1 and tester["by_status"]["running"] == 0
    manager = _get(client, auth, "security_manager@alpha.example.com")["sections"]["scans"]
    assert manager["scope"] == "company" and manager["by_status"]["completed"] == 1 and manager["by_status"]["running"] == 1
    assert len(manager["recent"]) == 2


def test_pending_authorizations_only_for_approvers(client, auth, world):
    assert _get(client, auth, "security_manager@alpha.example.com")["sections"]["pending_authorizations"] == 1
    assert "pending_authorizations" not in _get(client, auth, "penetration_tester@alpha.example.com")["sections"]


def test_reports_restricted_to_approved_for_download_only_roles(client, auth, world):
    for role in ("viewer", "security_analyst"):
        r = _get(client, auth, f"{role}@alpha.example.com")["sections"]["reports"]
        assert r["restricted_to_approved"] is True and r["by_status"]["draft"] == 0
        assert r["by_status"]["approved"] == 1 and r["by_status"]["released"] == 1
    for role in ("security_manager", "penetration_tester", "company_admin"):
        r = _get(client, auth, f"{role}@alpha.example.com")["sections"]["reports"]
        assert r["restricted_to_approved"] is False and r["by_status"]["draft"] == 1


def test_remediation_progress_and_overdue(client, auth, world):
    r = _get(client, auth, "security_analyst@alpha.example.com")["sections"]["remediation"]
    assert r == {"total": 2, "done": 1, "open": 1, "overdue": 1, "progress_pct": 50}


def test_company_usage_and_subscription_for_admin(client, auth, world):
    c = _get(client, auth, "company_admin@alpha.example.com")["sections"]["company"]
    assert c["subscription"]["plan"] == "standard" and c["usage"]["users"] == 5 and c["usage"]["assets"] == 1


def test_ceiling_removes_sections_immediately(client, auth, world, db):
    h = auth("security_manager@alpha.example.com")
    assert "assets" in client.get(f"{API}/dashboard", headers=h).json()["sections"]
    world["a"].permission_ceiling = [p for p in DEFAULT_TENANT_CEILING if p not in ("asset.view",)]
    db.commit()
    assert "assets" not in client.get(f"{API}/dashboard", headers=h).json()["sections"]


def test_policy_endpoint_lists_available_methods(client, auth, world):
    p = client.get(f"{API}/companies/me/policy", headers=auth("company_admin@alpha.example.com")).json()
    assert p["available_methods"] == list(SAFE_SCAN_METHODS) and p["require_mfa"] is False
