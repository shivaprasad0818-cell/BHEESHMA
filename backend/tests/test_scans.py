import uuid
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.core.security import utcnow
from app.models.models import (Asset, AssetType, AuditLog, AuthzStatus, ScanAuthorization, ScanJob, ScanResult, ScanStatus, Severity,
                               VulnStatus, Vulnerability, VulnerabilityEvidence)
from app.scanning import guard, runner
from app.scanning.base import AdapterError, AdapterResult, AdapterUnavailable, Finding, ScanTimeout

API = "/api/v1"
PUBLIC_IP = "93.184.216.34"


class FakeAdapter:
    """Stands in for a real tool so the runner can be tested deterministically."""
    TOOL, METHODS = "fake", ("tech_fingerprinting",)
    behaviour = staticmethod(lambda ctx: AdapterResult(tool="fake", version="1.0", raw="raw output", findings=[
        Finding(key="a", title="Missing header", description="d", severity="low", evidence="GET / -> 200 (no CSP)"),
        Finding(key="b", title="Version disclosed", description="d", severity="medium", evidence="Server: x/1.2")]))

    @staticmethod
    def availability(cfg):
        return True, "ready"

    @classmethod
    def run(cls, ctx):
        return cls.behaviour(ctx)


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path / "uploads"))
    monkeypatch.setattr(guard, "resolve", lambda host, internal_ok: [PUBLIC_IP])     # no real DNS in tests
    monkeypatch.setattr(runner, "METHOD_ADAPTER", {"tech_fingerprinting": FakeAdapter})
    FakeAdapter.behaviour = staticmethod(lambda ctx: AdapterResult(tool="fake", version="1.0", raw="raw output", findings=[
        Finding(key="a", title="Missing header", description="d", severity="low", evidence="GET / -> 200 (no CSP)"),
        Finding(key="b", title="Version disclosed", description="d", severity="medium", evidence="Server: x/1.2")]))


@pytest.fixture
def world(db, make_org, make_user, auth, monkeypatch):
    a, b = make_org("Acme"), make_org("Birch")
    users = {"mgr": make_user(a, "security_manager", "mgr@acme.example.com"), "tester": make_user(a, "penetration_tester", "t1@acme.example.com"),
             "tester2": make_user(a, "penetration_tester", "t2@acme.example.com"), "viewer": make_user(a, "viewer", "v@acme.example.com"),
             "analyst": make_user(a, "security_analyst", "an@acme.example.com"), "b_mgr": make_user(b, "security_manager", "m@birch.example.com")}
    h = {k: auth(u.email) for k, u in users.items()}
    asset = Asset(organization_id=a.id, name="Site", asset_type=AssetType.domain, target="acme.example.com", authorization_status=AuthzStatus.verified)
    db.add(asset); db.flush()
    now = utcnow()
    authz = ScanAuthorization(organization_id=a.id, asset_id=asset.id, requested_by=users["tester"].id, approved_by=users["mgr"].id, approved_at=now,
                              authorized_ranges=["acme.example.com"], allowed_methods=["tech_fingerprinting", "tls_audit", "web_baseline", "port_scan"],
                              window_start=now - timedelta(hours=1), window_end=now + timedelta(hours=8), max_requests_per_second=5, status=ScanStatus.approved)
    db.add(authz); db.commit()
    return {"org": a, "other": b, "users": users, "h": h, "asset": asset, "authz": authz}


def _launch(client, w, who="tester", **over):
    body = {"authorization_id": str(w["authz"].id), "methods": ["tech_fingerprinting"], **over}
    return client.post(f"{API}/scans", headers=w["h"][who], json=body)


def _run(db, job_id):
    return runner.execute(db, uuid.UUID(job_id))


# ---- creation and the scope guard -----------------------------------------------------------
def test_create_queues_a_scan_and_audits(client, world, db):
    r = _launch(client, world)
    assert r.status_code == 201, r.text
    j = r.json()
    assert j["status"] == "queued" and j["targets"] == ["acme.example.com"] and j["methods"] == ["tech_fingerprinting"] and j["created_by"] == "T1"
    assert db.scalar(select(AuditLog).where(AuditLog.action == "scan.queued"))


def test_visibility_and_permissions(client, world):
    j = _launch(client, world).json()
    assert client.get(f"{API}/scans/{j['id']}", headers=world["h"]["tester2"]).status_code == 404       # someone else's scan
    assert [x["id"] for x in client.get(f"{API}/scans", headers=world["h"]["tester2"]).json()] == []
    assert [x["id"] for x in client.get(f"{API}/scans", headers=world["h"]["mgr"]).json()] == [j["id"]]
    assert client.get(f"{API}/scans", headers=world["h"]["viewer"]).status_code == 403
    assert client.post(f"{API}/scans", headers=world["h"]["viewer"], json={"authorization_id": str(world["authz"].id), "methods": ["tech_fingerprinting"]}).status_code == 403
    assert _launch(client, world, "tester2").status_code == 404                                           # not their authorization


def test_cross_tenant_is_404(client, world):
    j = _launch(client, world).json()
    hb = world["h"]["b_mgr"]
    assert client.post(f"{API}/scans", headers=hb, json={"authorization_id": str(world["authz"].id), "methods": ["tech_fingerprinting"]}).status_code == 404
    assert client.get(f"{API}/scans/{j['id']}", headers=hb).status_code == 404
    assert client.post(f"{API}/scans/{j['id']}/cancel", headers=hb).status_code == 404
    assert client.get(f"{API}/scans", headers=hb).json() == []


@pytest.mark.parametrize("over,needle", [
    ({"methods": ["dns_enumeration"]}, "not covered"), ({"targets": ["other.example.org"]}, "outside the authorized"),
    ({"targets": ["evil-acme.example.com"]}, "outside the authorized"), ({"targets": ["acme.example.com.evil.org"]}, "outside the authorized"),
    ({"targets": ["10.0.0.0/24"]}, "outside the authorized"), ({"methods": ["web_baseline"]}, "not available"),
    ({"methods": ["web_active_safe"]}, "not available"), ({"methods": ["dependency_check"]}, "not available")])
def test_guard_refusals(client, world, over, needle):
    r = _launch(client, world, **over)
    assert r.status_code == 409 and needle in r.json()["detail"], r.text


def test_unknown_method_and_bad_params(client, world):
    assert _launch(client, world, methods=["exploit_sqli"]).status_code == 422
    assert _launch(client, world, upload_id="a" * 32).status_code == 422
    assert _launch(client, world, ports="1;rm -rf /").status_code == 422
    assert _launch(client, world, ports="70000").status_code == 422
    assert _launch(client, world, tls_ports=[0]).status_code == 422


def test_blocked_attempt_is_audited(client, world, db):
    _launch(client, world, targets=["other.example.org"])
    assert db.scalar(select(AuditLog).where(AuditLog.action == "scan.blocked", AuditLog.outcome == "denied"))


@pytest.mark.parametrize("mutate", [
    lambda w, db: setattr(w["authz"], "status", ScanStatus.requested), lambda w, db: setattr(w["authz"], "status", ScanStatus.cancelled),
    lambda w, db: setattr(w["authz"], "window_end", utcnow() - timedelta(minutes=1)), lambda w, db: setattr(w["authz"], "window_start", utcnow() + timedelta(hours=1)),
    lambda w, db: setattr(w["asset"], "authorization_status", AuthzStatus.revoked), lambda w, db: setattr(w["asset"], "retired_at", utcnow())])
def test_unusable_authorization_blocks_creation(client, world, db, mutate):
    mutate(world, db); db.commit()
    assert _launch(client, world).status_code == 409


def test_company_policy_applies_at_creation(client, world, db):
    world["org"].security_policy = {"require_mfa": False, "max_requests_per_second": 5, "allowed_methods": ["tls_audit"]}; db.commit()
    r = _launch(client, world)
    assert r.status_code == 409 and "policy" in r.json()["detail"]


def test_one_active_scan_per_asset_and_limit(client, world, db):
    assert _launch(client, world).status_code == 201
    assert _launch(client, world).status_code == 409
    from app.companies.service import set_subscription
    job = db.scalar(select(ScanJob)); job.status = ScanStatus.completed; db.commit()
    set_subscription(db, world["org"].id, "standard", {"max_scans_per_month": 1}); db.commit()
    r = _launch(client, world)
    assert r.status_code == 409 and "limit" in r.json()["detail"].lower()


def test_capabilities_are_honest(client, world):
    c = client.get(f"{API}/scans/capabilities", headers=world["h"]["tester"]).json()
    assert c["web_active_safe"]["available"] is False and "release" in c["web_active_safe"]["reason"]
    assert c["web_baseline"]["available"] is False and "ZAP" in c["web_baseline"]["reason"]
    assert c["dns_enumeration"]["available"] is True and c["port_scan"]["tool"] == "nmap"
    assert client.get(f"{API}/scans/capabilities", headers=world["h"]["viewer"]).status_code == 403


def test_cancel_rules(client, world):
    j = _launch(client, world).json()
    assert client.post(f"{API}/scans/{j['id']}/cancel", headers=world["h"]["tester2"]).status_code == 404
    r = client.post(f"{API}/scans/{j['id']}/cancel", headers=world["h"]["tester"])
    assert r.json()["status"] == "cancelled"
    assert client.post(f"{API}/scans/{j['id']}/cancel", headers=world["h"]["tester"]).status_code == 409


# ---- the worker ---------------------------------------------------------------------------------
def test_run_stores_results_findings_and_evidence(client, world, db, tmp_path):
    j = _launch(client, world).json()
    job = db.get(ScanJob, uuid.UUID(j["id"])); job.status = ScanStatus.running; db.commit()
    assert _run(db, j["id"]) == ScanStatus.completed
    res = db.scalar(select(ScanResult))
    assert res.tool == "fake" and res.summary["findings"] == 2 and len(res.raw_output_sha256) == 64
    assert (tmp_path / "evidence" / res.raw_output_ref).read_bytes() == b"raw output"
    vs = db.scalars(select(Vulnerability)).all()
    assert {v.title for v in vs} == {"Missing header", "Version disclosed"} and all(v.verified and v.status == VulnStatus.open for v in vs)
    assert all(v.organization_id == world["org"].id for v in vs)
    ev = db.scalars(select(VulnerabilityEvidence)).all()
    assert len(ev) == 2 and {e.content for e in ev} == {"GET / -> 200 (no CSP)", "Server: x/1.2"}
    assert db.get(Asset, world["asset"].id).last_scan_at is not None
    assert db.scalar(select(AuditLog).where(AuditLog.action == "scan.completed"))


def _rescan(client, world, db):
    j = _launch(client, world).json()
    db.get(ScanJob, uuid.UUID(j["id"])).status = ScanStatus.running; db.commit()
    return _run(db, j["id"])


def test_rescan_dedupes_and_preserves_triage(client, world, db):
    _rescan(client, world, db)
    a, b = db.scalars(select(Vulnerability).order_by(Vulnerability.title)).all()
    a.status = VulnStatus.false_positive; b.status = VulnStatus.resolved; b.resolved_at = utcnow(); db.commit()
    assert _rescan(client, world, db) == ScanStatus.completed
    db.expire_all()
    a, b = db.scalars(select(Vulnerability).order_by(Vulnerability.title)).all()
    assert db.scalars(select(Vulnerability)).all().__len__() == 2             # same fingerprints: no duplicates
    assert a.status == VulnStatus.false_positive                                # a human decision is never overwritten
    assert b.status == VulnStatus.open and b.resolved_at is None                # a resolved issue that reappears is reopened
    assert len(db.scalars(select(VulnerabilityEvidence).where(VulnerabilityEvidence.vulnerability_id == b.id)).all()) == 2


@pytest.mark.parametrize("mutate,needle", [
    (lambda w: setattr(w["authz"], "status", ScanStatus.cancelled), "cancelled"),
    (lambda w: setattr(w["asset"], "authorization_status", AuthzStatus.revoked), "not verified"),
    (lambda w: setattr(w["asset"], "retired_at", utcnow()), "retired"),
    (lambda w: setattr(w["authz"], "window_end", utcnow() - timedelta(seconds=1)), "ended")])
def test_worker_rechecks_the_guard(client, world, db, mutate, needle):
    j = _launch(client, world).json()
    mutate(world); db.commit()
    db.get(ScanJob, uuid.UUID(j["id"])).status = ScanStatus.running; db.commit()
    assert _run(db, j["id"]) == ScanStatus.failed
    job = db.get(ScanJob, uuid.UUID(j["id"]))
    assert "scope guard" in job.error and needle in job.error
    assert db.scalars(select(ScanResult)).all() == []                            # nothing ran


def test_worker_rechecks_policy(client, world, db):
    j = _launch(client, world).json()
    world["org"].security_policy = {"require_mfa": False, "max_requests_per_second": 5, "allowed_methods": ["tls_audit"]}; db.commit()
    db.get(ScanJob, uuid.UUID(j["id"])).status = ScanStatus.running; db.commit()
    assert _run(db, j["id"]) == ScanStatus.failed and "policy" in db.get(ScanJob, uuid.UUID(j["id"])).error


def test_worker_refuses_internal_resolution(client, world, db, monkeypatch):
    j = _launch(client, world).json()
    def deny(host, internal_ok): raise guard.GuardError(f"{host} resolves to 10.0.0.5, which is not a permitted scan address")
    monkeypatch.setattr(guard, "resolve", deny)
    db.get(ScanJob, uuid.UUID(j["id"])).status = ScanStatus.running; db.commit()
    assert _run(db, j["id"]) == ScanStatus.failed and "not a permitted scan address" in db.get(ScanJob, uuid.UUID(j["id"])).error


@pytest.mark.parametrize("behaviour,status,needle", [
    (lambda ctx: (_ for _ in ()).throw(AdapterError("tool exploded")), ScanStatus.failed, "tool exploded"),
    (lambda ctx: (_ for _ in ()).throw(AdapterUnavailable("tool missing")), ScanStatus.failed, "tool missing"),
    (lambda ctx: (_ for _ in ()).throw(ScanTimeout()), ScanStatus.timed_out, "time limit"),
    (lambda ctx: (_ for _ in ()).throw(RuntimeError("boom secret-detail")), ScanStatus.failed, "Unexpected error")])
def test_failures_never_leave_a_job_running(client, world, db, behaviour, status, needle):
    FakeAdapter.behaviour = staticmethod(behaviour)
    j = _launch(client, world).json()
    db.get(ScanJob, uuid.UUID(j["id"])).status = ScanStatus.running; db.commit()
    assert _run(db, j["id"]) == status
    job = db.get(ScanJob, uuid.UUID(j["id"]))
    assert needle in job.error and job.finished_at is not None and "secret-detail" not in job.error


def test_cancel_while_running(client, world, db):
    def behaviour(ctx):
        job = db.scalar(select(ScanJob)); job.cancel_requested = True; db.commit()
        ctx.check()
        return AdapterResult(tool="fake")
    FakeAdapter.behaviour = staticmethod(behaviour)
    j = _launch(client, world).json()
    db.get(ScanJob, uuid.UUID(j["id"])).status = ScanStatus.running; db.commit()
    assert _run(db, j["id"]) == ScanStatus.cancelled


def test_rate_and_deadline_are_bounded_by_authorization(client, world, db):
    seen = {}
    def behaviour(ctx):
        seen.update(rps=ctx.rps, remaining=ctx.remaining(), ips=ctx.ips, targets=ctx.targets)
        return AdapterResult(tool="fake")
    FakeAdapter.behaviour = staticmethod(behaviour)
    world["authz"].window_end = utcnow() + timedelta(seconds=90); db.commit()
    j = _launch(client, world, timeout_seconds=7200).json()
    db.get(ScanJob, uuid.UUID(j["id"])).status = ScanStatus.running; db.commit()
    _run(db, j["id"])
    assert seen["rps"] == 5 and seen["remaining"] <= 90 and seen["ips"] == {"acme.example.com": [PUBLIC_IP]}


def test_claim_order_and_web_exclusivity(client, world, db):
    now = utcnow()
    def mk(module, status, offset=0, cancel=False):
        j = ScanJob(organization_id=world["org"].id, asset_id=world["asset"].id, authorization_id=world["authz"].id, created_by=world["users"]["tester"].id, module=module,
                    profile="custom", status=status, methods=[], targets=[], params={}, cancel_requested=cancel); db.add(j); db.flush()
        j.created_at = now + timedelta(seconds=offset); return j
    web_running = mk("web", ScanStatus.running)
    queued_web = mk("web", ScanStatus.queued, 1)
    cancelled = mk("recon", ScanStatus.queued, 2, cancel=True)
    recon = mk("recon", ScanStatus.queued, 3); db.commit()
    assert runner.claim_next(db, "w1") == recon.id                               # web busy -> skips the queued web job; cancelled is never claimed
    assert runner.claim_next(db, "w1") is None
    web_running.status = ScanStatus.completed; db.commit()
    assert runner.claim_next(db, "w2") == queued_web.id
    assert db.get(ScanJob, queued_web.id).worker_id == "w2" and db.get(ScanJob, queued_web.id).status == ScanStatus.running


def test_reaper_times_out_lost_jobs(client, world, db):
    j = _launch(client, world).json()
    job = db.get(ScanJob, uuid.UUID(j["id"])); job.status = ScanStatus.running; job.timeout_seconds = 60; job.started_at = utcnow() - timedelta(seconds=400); db.commit()
    assert runner.reap_stale(db) == 1 and db.get(ScanJob, job.id).status == ScanStatus.timed_out


# ---- findings API -----------------------------------------------------------------------------------
@pytest.fixture
def findings(client, world, db):
    _rescan(client, world, db)
    vs = db.scalars(select(Vulnerability)).all()
    other = Vulnerability(organization_id=world["other"].id, asset_id=world["asset"].id, title="B finding", description="x", severity=Severity.critical,
                          fingerprint="zz", status=VulnStatus.confirmed)
    db.add(other); db.commit()
    return {v.title: v for v in vs}


def test_findings_listing_order_and_isolation(client, world, findings):
    rows = client.get(f"{API}/vulnerabilities", headers=world["h"]["analyst"]).json()
    assert [r["severity"] for r in rows] == ["medium", "low"] and "B finding" not in {r["title"] for r in rows}
    assert client.get(f"{API}/vulnerabilities", headers=world["h"]["b_mgr"]).json()[0]["title"] == "B finding"
    assert client.get(f"{API}/vulnerabilities", headers=world["h"]["analyst"], params={"severity": "low"}).json()[0]["title"] == "Missing header"


def test_detail_has_evidence_and_blocks_other_tenants(client, world, findings):
    v = findings["Missing header"]
    d = client.get(f"{API}/vulnerabilities/{v.id}", headers=world["h"]["analyst"]).json()
    assert d["evidence"][0]["content"] == "GET / -> 200 (no CSP)" and d["allowed_transitions"] == ["accepted_risk", "confirmed", "false_positive"]
    assert client.get(f"{API}/vulnerabilities/{v.id}", headers=world["h"]["b_mgr"]).status_code == 404


def test_viewer_sees_only_reviewed_findings(client, world, findings, db):
    v = findings["Missing header"]
    assert client.get(f"{API}/vulnerabilities", headers=world["h"]["viewer"]).json() == []
    assert client.get(f"{API}/vulnerabilities/{v.id}", headers=world["h"]["viewer"]).status_code == 404
    assert client.patch(f"{API}/vulnerabilities/{v.id}/status", headers=world["h"]["viewer"], json={"status": "confirmed"}).status_code == 403
    client.patch(f"{API}/vulnerabilities/{v.id}/status", headers=world["h"]["analyst"], json={"status": "confirmed"})
    rows = client.get(f"{API}/vulnerabilities", headers=world["h"]["viewer"]).json()
    assert [r["title"] for r in rows] == ["Missing header"]
    assert client.get(f"{API}/vulnerabilities/{v.id}", headers=world["h"]["viewer"]).json()["allowed_transitions"] == []


def test_triage_transitions(client, world, findings, db):
    v, h = findings["Version disclosed"], world["h"]["analyst"]
    url = f"{API}/vulnerabilities/{v.id}/status"
    assert client.patch(url, headers=h, json={"status": "resolved"}).status_code == 409           # must be confirmed first
    assert client.patch(url, headers=h, json={"status": "false_positive"}).status_code == 422      # needs a reason
    assert client.patch(url, headers=h, json={"status": "confirmed"}).status_code == 200
    assert client.patch(url, headers=h, json={"status": "resolved", "note": "patched"}).json()["resolved_at"] is not None
    assert client.patch(url, headers=h, json={"status": "open"}).json()["resolved_at"] is None
    assert client.patch(url, headers=world["h"]["b_mgr"], json={"status": "confirmed"}).status_code == 404
    assert db.scalar(select(AuditLog).where(AuditLog.action == "vulnerability.status_changed"))
