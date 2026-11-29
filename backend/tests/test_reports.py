import csv, io, json

import pytest
from sqlalchemy import select

from app.models.models import (Asset, AssetType, AuditLog, AuthzStatus, Report, Severity, VulnStatus, Vulnerability, VulnerabilityEvidence)
from app.reports import build

API = "/api/v1"


@pytest.fixture(autouse=True)
def dirs(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORT_DIR", str(tmp_path / "reports"))


@pytest.fixture
def world(db, make_org, make_user, auth):
    a, b = make_org("Acme"), make_org("Birch")
    u = {"mgr": make_user(a, "security_manager", "mgr@acme.example.com"), "admin": make_user(a, "company_admin", "adm@acme.example.com"),
         "tester": make_user(a, "penetration_tester", "t@acme.example.com"), "viewer": make_user(a, "viewer", "v@acme.example.com"),
         "analyst": make_user(a, "security_analyst", "an@acme.example.com"), "b_mgr": make_user(b, "security_manager", "m@birch.example.com")}
    h = {k: auth(x.email) for k, x in u.items()}
    asset = Asset(organization_id=a.id, name="Site", asset_type=AssetType.domain, target="acme.example.com", authorization_status=AuthzStatus.verified)
    db.add(asset); db.flush()
    vs = {}
    for key, title, sev, st in (("c", "=cmd|calc injection <b>x</b>", Severity.high, VulnStatus.confirmed), ("o", "Open one", Severity.low, VulnStatus.open),
                                ("f", "False alarm", Severity.medium, VulnStatus.false_positive)):
        v = Vulnerability(organization_id=a.id, asset_id=asset.id, title=title, description="desc <script>alert(1)</script>", severity=sev, status=st, fingerprint=key, cve_ids=[])
        db.add(v); db.flush(); vs[key] = v
        db.add(VulnerabilityEvidence(organization_id=a.id, vulnerability_id=v.id, kind="scanner_output", content="Server: nginx", sha256="a" * 64))
    vs["c"].ai_assessment = {"model": "m", "generated_at": "t", "summary": [{"text": "explains E1"}], "remediation": [{"text": "hide banner"}]}
    db.commit()
    return {"h": h, "org": a, "vs": vs, "asset": asset}


def make(client, w, who="mgr", **body):
    return client.post(f"{API}/reports", headers=w["h"][who], json={"title": "Q4 report", **body})


def flow_to(client, w, status):
    rid = make(client, w).json()["id"]
    steps = {"submitted": [("tester", "submit")], "approved": [("tester", "submit"), ("admin", "approve")],
             "released": [("tester", "submit"), ("admin", "approve"), ("admin", "release")]}[status]
    for who, act in steps:
        assert client.post(f"{API}/reports/{rid}/{act}", headers=w["h"][who]).status_code == 200
    return rid


def test_generate_reviewed_only_by_default(client, world):
    r = make(client, world)
    assert r.status_code == 201 and r.json()["status"] == "draft" and r.json()["actions"] == ["submit", "delete"]
    d = client.get(f"{API}/reports/{r.json()['id']}", headers=world["h"]["mgr"]).json()
    assert d["total"] == 1 and d["findings"][0]["status"] == "confirmed"          # open + false positive excluded
    d2 = client.get(f"{API}/reports/{make(client, world, include_unreviewed=True).json()['id']}", headers=world["h"]["mgr"]).json()
    assert d2["total"] == 2                                                         # false positives never included


def test_permissions_to_generate(client, world):
    for who in ("tester", "viewer", "analyst"):
        assert make(client, world, who).status_code == 403


def test_workflow_and_separation_of_duties(client, world):
    h = world["h"]
    rid = make(client, world).json()["id"]
    assert client.post(f"{API}/reports/{rid}/approve", headers=h["admin"]).status_code == 409          # not submitted
    assert client.post(f"{API}/reports/{rid}/submit", headers=h["viewer"]).status_code == 403
    assert client.post(f"{API}/reports/{rid}/submit", headers=h["mgr"]).status_code == 200            # generator may submit
    assert client.post(f"{API}/reports/{rid}/approve", headers=h["mgr"]).status_code == 403           # but not approve own
    assert client.post(f"{API}/reports/{rid}/approve", headers=h["tester"]).status_code == 403
    assert client.post(f"{API}/reports/{rid}/release", headers=h["admin"]).status_code == 409         # not approved yet
    assert client.post(f"{API}/reports/{rid}/approve", headers=h["admin"]).json()["status"] == "approved"
    assert client.post(f"{API}/reports/{rid}/release", headers=h["admin"]).json()["status"] == "released"
    assert client.post(f"{API}/reports/{rid}/submit", headers=h["mgr"]).status_code == 409
    assert client.delete(f"{API}/reports/{rid}", headers=h["mgr"]).status_code == 409


def test_reject_returns_to_draft_with_note(client, world):
    rid = flow_to(client, world, "submitted")
    assert client.post(f"{API}/reports/{rid}/reject", headers=world["h"]["admin"], json={"note": "x"}).status_code == 422
    r = client.post(f"{API}/reports/{rid}/reject", headers=world["h"]["admin"], json={"note": "Missing asset detail"})
    assert r.json()["status"] == "draft" and r.json()["review_note"] == "Missing asset detail"


def test_viewers_see_only_released(client, world):
    draft = make(client, world).json()["id"]
    rel = flow_to(client, world, "released")
    h = world["h"]["viewer"]
    ids = [x["id"] for x in client.get(f"{API}/reports", headers=h).json()]
    assert ids == [rel]
    assert client.get(f"{API}/reports/{draft}", headers=h).status_code == 404
    assert client.get(f"{API}/reports/{draft}/download", headers=h).status_code == 404
    assert client.get(f"{API}/reports/{rel}/download?format=pdf", headers=h).status_code == 200
    assert client.get(f"{API}/reports/{rel}", headers=h).json()["actions"] == []


def test_tenant_isolation(client, world):
    rid = flow_to(client, world, "released")
    h = world["h"]["b_mgr"]
    assert client.get(f"{API}/reports", headers=h).json() == []
    for path in (f"{rid}", f"{rid}/download"):
        assert client.get(f"{API}/reports/{path}", headers=h).status_code == 404
    assert client.post(f"{API}/reports/{rid}/reject", headers=h, json={"note": "hello there"}).status_code == 404
    assert client.post(f"{API}/reports", headers=h, json={"title": "Sneaky", "asset_id": str(world["asset"].id)}).status_code == 404


def test_formats_and_status_banner(client, world):
    rid = make(client, world, include_unreviewed=True).json()["id"]
    h = world["h"]["mgr"]
    pdf = client.get(f"{API}/reports/{rid}/download?format=pdf", headers=h)
    assert pdf.content[:5] == b"%PDF-" and pdf.headers["content-disposition"].startswith("attachment")
    html = client.get(f"{API}/reports/{rid}/download?format=html", headers=h)
    assert "Draft - not released" in html.text and "<script>" not in html.text and "&lt;script&gt;" in html.text and "&lt;b&gt;x" in html.text
    assert "AI-generated, not verified" in html.text and html.headers["content-security-policy"] == "sandbox"
    rows = list(csv.reader(io.StringIO(client.get(f"{API}/reports/{rid}/download?format=csv", headers=h).text)))
    titles = [r[3] for r in rows[2:]]
    assert "'=cmd|calc injection <b>x</b>" in titles                                 # formula neutralised
    assert client.get(f"{API}/reports/{rid}/download?format=exe", headers=h).status_code == 422


def test_snapshot_is_frozen_and_tamper_detected(client, db, world):
    rid = make(client, world).json()["id"]
    h = world["h"]["mgr"]
    world["vs"]["c"].title = "Changed later"; db.commit()
    assert "Changed later" not in client.get(f"{API}/reports/{rid}/download?format=html", headers=h).text
    rep = db.get(Report, __import__("uuid").UUID(rid))
    (build.report_dir() / rep.file_refs["snapshot"]).write_bytes(b'{"tampered":true}')
    r = client.get(f"{API}/reports/{rid}/download?format=pdf", headers=h)
    assert r.status_code == 500 and "integrity" in r.json()["detail"]
    assert "report.integrity_failure" in [x.action for x in db.scalars(select(AuditLog))]


def test_audit_trail(client, db, world):
    rid = flow_to(client, world, "released")
    client.get(f"{API}/reports/{rid}/download?format=csv", headers=world["h"]["viewer"])
    acts = [x.action for x in db.scalars(select(AuditLog))]
    for a in ("report.generated", "report.submit", "report.approve", "report.release", "report.downloaded"):
        assert a in acts


def test_scan_scoped_report(client, db, world):
    from app.models.models import ScanJob, ScanResult, ScanAuthorization, ScanStatus
    from app.core.security import utcnow
    from datetime import timedelta
    org = world["org"]; mgr = db.scalar(select(__import__("app.models.models", fromlist=["User"]).User).where(__import__("app.models.models", fromlist=["User"]).User.email == "mgr@acme.example.com"))
    now = utcnow()
    az = ScanAuthorization(organization_id=org.id, asset_id=world["asset"].id, requested_by=mgr.id, authorized_ranges=["acme.example.com"], allowed_methods=["tech_fingerprinting"],
                           window_start=now, window_end=now + timedelta(hours=1), max_requests_per_second=1, status=ScanStatus.approved)
    db.add(az); db.flush()
    job = ScanJob(organization_id=org.id, asset_id=world["asset"].id, authorization_id=az.id, created_by=mgr.id, module="web", profile="p", methods=["tech_fingerprinting"])
    db.add(job); db.flush()
    sr = ScanResult(organization_id=org.id, scan_job_id=job.id, tool="fake"); db.add(sr); db.flush()
    world["vs"]["c"].scan_result_id = sr.id; db.commit()
    d = client.get(f"{API}/reports/{make(client, world, scan_job_id=str(job.id), include_unreviewed=True).json()['id']}", headers=world["h"]["mgr"]).json()
    assert d["total"] == 1


def test_db_report_storage_roundtrip_and_tamper(client, db, world, monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(build, "get_settings", lambda: type("S", (), {"report_storage": "db"})())
    rid = make(client, world).json()["id"]
    h = world["h"]["mgr"]
    rep = db.get(Report, __import__("uuid").UUID(rid))
    assert rep.file_refs == {"snapshot": "db"} and rep.snapshot_json and not (build.report_dir() / str(world["org"].id)).exists()
    assert client.get(f"{API}/reports/{rid}/download?format=pdf", headers=h).content[:5] == b"%PDF-"
    rep.snapshot_json = rep.snapshot_json.replace("Q4 report", "Edited")
    db.commit()
    assert client.get(f"{API}/reports/{rid}/download?format=pdf", headers=h).status_code == 500
    assert client.delete(f"{API}/reports/{rid}", headers=h).status_code == 200
