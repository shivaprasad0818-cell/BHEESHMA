import uuid
from datetime import timedelta

import dns.resolver
import pytest
from sqlalchemy import select

from app.assets import verification as ver
from app.assets.service import authorization_usable
from app.core.security import utcnow
from app.models.models import Asset, AuditLog, AuthzStatus, ScanAuthorization, ScanStatus

API = "/api/v1"


@pytest.fixture
def world(db, make_org, make_user, auth):
    a, b = make_org("Acme"), make_org("Birch")
    users = {
        "admin": make_user(a, "company_admin", "admin@acme.example.com"),
        "mgr": make_user(a, "security_manager", "mgr@acme.example.com"),
        "mgr2": make_user(a, "security_manager", "mgr2@acme.example.com"),
        "tester": make_user(a, "penetration_tester", "tester@acme.example.com"),
        "tester2": make_user(a, "penetration_tester", "tester2@acme.example.com"),
        "viewer": make_user(a, "viewer", "viewer@acme.example.com"),
        "b_mgr": make_user(b, "security_manager", "mgr@birch.example.com"),
    }
    h = {k: auth(u.email) for k, u in users.items()}
    return {"orgs": (a, b), "users": users, "h": h}


def _asset(client, h, target="acme.example.com", type_="domain", **kw):
    r = client.post(f"{API}/assets", headers=h, json={"name": "Main site", "asset_type": type_, "target": target, **kw})
    assert r.status_code == 201, r.text
    return r.json()


def _verified(client, h, monkeypatch, target="acme.example.com"):
    a = _asset(client, h, target)
    monkeypatch.setattr(ver, "check_dns_txt", lambda host, token: None)
    client.post(f"{API}/assets/{a['id']}/verification", headers=h, json={"method": "dns_txt"})
    r = client.post(f"{API}/assets/{a['id']}/verification/check", headers=h)
    assert r.status_code == 200 and r.json()["authorization_status"] == "verified", r.text
    return a


def _window(hours=24, start_in=0):
    s = utcnow() + timedelta(hours=start_in)
    return {"window_start": s.isoformat(), "window_end": (s + timedelta(hours=hours)).isoformat()}


def _req(asset_id, **over):
    body = {"asset_id": asset_id, "authorized_ranges": ["acme.example.com"], "allowed_methods": ["port_scan", "tls_audit"],
            "max_requests_per_second": 5, **_window()}
    body.update(over)
    return body


# ---- registration -----------------------------------------------------------------------
def test_create_normalizes_and_audits(client, world, db):
    a = _asset(client, world["h"]["mgr"], "WWW.Acme.Example.com.")
    assert a["target"] == "www.acme.example.com" and a["authorization_status"] == "unverified"
    assert db.scalar(select(AuditLog).where(AuditLog.action == "asset.created"))


@pytest.mark.parametrize("type_,target", [
    ("domain", "localhost"), ("ip", "127.0.0.1"), ("ip", "169.254.169.254"), ("ip", "10.0.0.5"), ("server", "192.168.1.10"),
    ("web_app", "http://user:pw@x.example.com"), ("web_app", "ftp://x.example.com"), ("internal_network", "10.0.0.0/8"),
    ("internal_network", "127.0.0.0/24"), ("domain", "not a domain")])
def test_dangerous_or_invalid_targets_rejected(client, world, type_, target):
    r = client.post(f"{API}/assets", headers=world["h"]["mgr"], json={"name": "x1", "asset_type": type_, "target": target})
    assert r.status_code == 422, (target, r.text)


def test_duplicate_and_limit(client, world, db):
    _asset(client, world["h"]["mgr"])
    assert client.post(f"{API}/assets", headers=world["h"]["mgr"], json={"name": "dup", "asset_type": "domain", "target": "ACME.example.com"}).status_code == 409
    from app.companies.service import set_subscription
    set_subscription(db, world["orgs"][0].id, "standard", {"max_assets": 1}); db.commit()
    r = client.post(f"{API}/assets", headers=world["h"]["mgr"], json={"name": "two", "asset_type": "domain", "target": "two.example.com"})
    assert r.status_code == 409 and "limit" in r.json()["detail"].lower()


def test_permissions(client, world):
    for who, code in (("tester", 403), ("viewer", 403)):  # may view, may not register
        assert client.post(f"{API}/assets", headers=world["h"][who], json={"name": "x1", "asset_type": "domain", "target": "z.example.com"}).status_code == code
    a = _asset(client, world["h"]["admin"])
    assert client.get(f"{API}/assets/{a['id']}", headers=world["h"]["viewer"]).status_code == 200
    assert client.patch(f"{API}/assets/{a['id']}", headers=world["h"]["viewer"], json={"name": "hacked"}).status_code == 403
    assert client.post(f"{API}/assets/{a['id']}/retire", headers=world["h"]["tester"]).status_code == 403


def test_platform_account_has_no_assets(client, world, super_admin, auth):
    h = auth(super_admin.email)
    assert client.get(f"{API}/assets", headers=h).status_code == 404


def test_target_and_type_are_immutable(client, world):
    h = world["h"]["mgr"]
    a = _asset(client, h)
    r = client.patch(f"{API}/assets/{a['id']}", headers=h, json={"target": "evil.example.com", "asset_type": "ip", "criticality": 5})
    assert r.status_code == 200 and r.json()["target"] == "acme.example.com" and r.json()["asset_type"] == "domain" and r.json()["criticality"] == 5


# ---- tenant isolation ---------------------------------------------------------------------
def test_cross_tenant_everything_is_404(client, world, monkeypatch):
    h, hb = world["h"]["mgr"], world["h"]["b_mgr"]
    a = _verified(client, h, monkeypatch)
    az = client.post(f"{API}/scan-authorizations", headers=world["h"]["tester"], json=_req(a["id"])).json()
    assert client.get(f"{API}/assets", headers=hb).json() == []
    for method, path, body in [
        ("get", f"/assets/{a['id']}", None), ("patch", f"/assets/{a['id']}", {"name": "zz"}),
        ("post", f"/assets/{a['id']}/retire", None), ("post", f"/assets/{a['id']}/verification", {"method": "dns_txt"}),
        ("post", f"/assets/{a['id']}/verification/check", None), ("post", f"/assets/{a['id']}/verification/revoke", None),
        ("post", f"/assets/{a['id']}/verification/manual", {"document_ref": "doc-1", "statement": "we own this network"}),
        ("get", f"/scan-authorizations/{az['id']}", None), ("post", f"/scan-authorizations/{az['id']}/approve", {}),
        ("post", f"/scan-authorizations/{az['id']}/reject", {"note": "no"}), ("post", f"/scan-authorizations/{az['id']}/cancel", {})]:
        r = getattr(client, method)(f"{API}{path}", headers=hb, **({"json": body} if body is not None else {}))
        assert r.status_code == 404, (path, r.status_code)
    assert client.get(f"{API}/scan-authorizations", headers=hb).json() == []
    # B cannot request a scan against A's asset either
    assert client.post(f"{API}/scan-authorizations", headers=hb, json=_req(a["id"])).status_code == 404
    # nothing changed
    assert client.get(f"{API}/assets/{a['id']}", headers=h).json()["authorization_status"] == "verified"


# ---- ownership verification ----------------------------------------------------------------
def test_verification_flow_and_token_is_not_kept(client, world, monkeypatch, db):
    h = world["h"]["mgr"]
    a = _asset(client, h)
    r = client.post(f"{API}/assets/{a['id']}/verification", headers=h, json={"method": "dns_txt"}).json()
    inst = r["verification"]["instructions"]
    assert r["authorization_status"] == "pending" and inst["record_name"] == "_bheeshma-verify.acme.example.com"
    token = inst["record_value"].split("=", 1)[1]
    seen = {}
    monkeypatch.setattr(ver, "check_dns_txt", lambda host, t: seen.update(host=host, token=t))
    ok = client.post(f"{API}/assets/{a['id']}/verification/check", headers=h).json()
    assert ok["authorization_status"] == "verified" and seen == {"host": "acme.example.com", "token": token}
    assert "instructions" not in ok["verification"]
    assert "token" not in db.get(Asset, uuid.UUID(a["id"])).ownership_proof


def test_failed_check_stays_pending_and_is_audited(client, world, monkeypatch, db):
    h = world["h"]["mgr"]
    a = _asset(client, h)
    client.post(f"{API}/assets/{a['id']}/verification", headers=h, json={"method": "http_file"})
    def boom(host, token): raise ver.VerificationError("file missing")
    monkeypatch.setattr(ver, "check_http_file", boom)
    r = client.post(f"{API}/assets/{a['id']}/verification/check", headers=h)
    assert r.status_code == 422 and "file missing" in r.json()["detail"]
    assert client.get(f"{API}/assets/{a['id']}", headers=h).json()["authorization_status"] == "pending"
    assert db.scalar(select(AuditLog).where(AuditLog.action == "asset.verification_failed"))


def test_check_requires_started_verification(client, world):
    a = _asset(client, world["h"]["mgr"])
    assert client.post(f"{API}/assets/{a['id']}/verification/check", headers=world["h"]["mgr"]).status_code == 409


def test_dns_check_matches_exact_token(monkeypatch):
    class RR:  # minimal TXT rdata
        def __init__(self, s): self.strings = [s.encode()]
    monkeypatch.setattr(dns.resolver, "resolve", lambda *a, **k: [RR("v=spf1 -all"), RR("bheeshma-verification=tok123")])
    ver.check_dns_txt("acme.example.com", "tok123")
    with pytest.raises(ver.VerificationError):
        ver.check_dns_txt("acme.example.com", "other")
    def nx(*a, **k): raise dns.resolver.NXDOMAIN()
    monkeypatch.setattr(dns.resolver, "resolve", nx)
    with pytest.raises(ver.VerificationError):
        ver.check_dns_txt("acme.example.com", "tok123")


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "169.254.169.254", "::1"])
def test_http_check_refuses_non_public_resolution(monkeypatch, ip):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", (ip, 80))])
    called = []
    monkeypatch.setattr(ver.httpx, "Client", lambda *a, **k: called.append(1))
    with pytest.raises(ver.VerificationError):
        ver.check_http_file("evil.example.com", "t")
    assert not called  # no request was ever made


def test_manual_attestation_needs_an_approver_and_networks_cannot_use_dns(client, world):
    net = _asset(client, world["h"]["mgr"], "10.20.0.0/24", "internal_network")
    assert net["verification_methods"] == []
    assert client.post(f"{API}/assets/{net['id']}/verification", headers=world["h"]["mgr"], json={"method": "dns_txt"}).status_code == 422
    body = {"document_ref": "LOA-2026-14", "statement": "Network owned by Acme IT, per signed letter."}
    assert client.post(f"{API}/assets/{net['id']}/verification/manual", headers=world["h"]["tester"], json=body).status_code == 403
    r = client.post(f"{API}/assets/{net['id']}/verification/manual", headers=world["h"]["mgr"], json=body)
    assert r.status_code == 200 and r.json()["verification"]["method"] == "manual"


# ---- scan authorizations --------------------------------------------------------------------
def test_request_requires_verified_asset(client, world):
    a = _asset(client, world["h"]["mgr"])
    r = client.post(f"{API}/scan-authorizations", headers=world["h"]["tester"], json=_req(a["id"]))
    assert r.status_code == 409


@pytest.mark.parametrize("over,code", [
    ({"allowed_methods": ["sql_injection_exploit"]}, 422), ({"allowed_methods": ["port_scan", "dos"]}, 422),
    ({"authorized_ranges": ["other.example.org"]}, 422), ({"authorized_ranges": ["127.0.0.1"]}, 422),
    ({"authorized_ranges": ["acme.example.com.evil.com"]}, 422), ({"max_requests_per_second": 51}, 422),
    ({"window_start": "2026-01-01T00:00:00", "window_end": "2026-01-02T00:00:00"}, 422),
    ({**_window(hours=24 * 31)}, 422), ({"window_start": (utcnow() + timedelta(hours=5)).isoformat(), "window_end": (utcnow() + timedelta(hours=1)).isoformat()}, 422),
    ({**_window(hours=2, start_in=-48)}, 422), ({"authorized_ranges": []}, 422)])
def test_request_validation(client, world, monkeypatch, over, code):
    a = _verified(client, world["h"]["mgr"], monkeypatch)
    r = client.post(f"{API}/scan-authorizations", headers=world["h"]["tester"], json=_req(a["id"], **over))
    assert r.status_code == code, r.text


def test_subdomain_in_scope_and_ranges_normalized(client, world, monkeypatch):
    a = _verified(client, world["h"]["mgr"], monkeypatch)
    r = client.post(f"{API}/scan-authorizations", headers=world["h"]["tester"],
                    json=_req(a["id"], authorized_ranges=["API.acme.example.com", "acme.example.com"]))
    assert r.status_code == 201 and r.json()["authorized_ranges"] == ["acme.example.com", "api.acme.example.com"]


def test_network_scope_must_be_inside_asset(client, world):
    h = world["h"]["mgr"]
    net = _asset(client, h, "10.20.0.0/24", "internal_network")
    client.post(f"{API}/assets/{net['id']}/verification/manual", headers=h, json={"document_ref": "LOA-1", "statement": "Owned by us, see letter."})
    ok = client.post(f"{API}/scan-authorizations", headers=world["h"]["tester"], json=_req(net["id"], authorized_ranges=["10.20.0.0/28"]))
    assert ok.status_code == 201
    for bad in ("10.20.0.0/16", "10.21.0.0/24", "10.0.0.0/8"):
        assert client.post(f"{API}/scan-authorizations", headers=world["h"]["tester"], json=_req(net["id"], authorized_ranges=[bad])).status_code == 422


def test_company_policy_limits_methods_and_rate(client, world, monkeypatch):
    a = _verified(client, world["h"]["mgr"], monkeypatch)
    assert client.put(f"{API}/companies/me/policy", headers=world["h"]["admin"],
                      json={"require_mfa": False, "max_requests_per_second": 3, "allowed_methods": ["tls_audit"]}).status_code == 200
    t = world["h"]["tester"]
    assert client.post(f"{API}/scan-authorizations", headers=t, json=_req(a["id"])).status_code == 422  # port_scan blocked, rate 5 > 3
    assert client.post(f"{API}/scan-authorizations", headers=t, json=_req(a["id"], allowed_methods=["tls_audit"], max_requests_per_second=3)).status_code == 201


def test_separation_of_duties_and_approval(client, world, monkeypatch, db):
    a = _verified(client, world["h"]["mgr"], monkeypatch)
    az = client.post(f"{API}/scan-authorizations", headers=world["h"]["mgr"], json=_req(a["id"])).json()  # a manager requests…
    r = client.post(f"{API}/scan-authorizations/{az['id']}/approve", headers=world["h"]["mgr"], json={})
    assert r.status_code == 403 and "own request" in r.json()["detail"]          # …and cannot approve it
    assert db.scalar(select(AuditLog).where(AuditLog.action == "scan_authorization.self_approval_blocked"))
    assert client.post(f"{API}/scan-authorizations/{az['id']}/approve", headers=world["h"]["tester"], json={}).status_code == 403
    ok = client.post(f"{API}/scan-authorizations/{az['id']}/approve", headers=world["h"]["mgr2"], json={"note": "scope confirmed"})
    assert ok.status_code == 200 and ok.json()["status"] == "approved" and ok.json()["approved_by"] == "Mgr2"
    assert client.post(f"{API}/scan-authorizations/{az['id']}/approve", headers=world["h"]["admin"], json={}).status_code == 409  # not twice


def test_reject_needs_reason_and_is_final(client, world, monkeypatch):
    a = _verified(client, world["h"]["mgr"], monkeypatch)
    az = client.post(f"{API}/scan-authorizations", headers=world["h"]["tester"], json=_req(a["id"])).json()
    assert client.post(f"{API}/scan-authorizations/{az['id']}/reject", headers=world["h"]["mgr"], json={}).status_code == 422
    r = client.post(f"{API}/scan-authorizations/{az['id']}/reject", headers=world["h"]["mgr"], json={"note": "Window too broad"})
    assert r.json()["status"] == "rejected" and r.json()["decision_note"] == "Window too broad"
    assert client.post(f"{API}/scan-authorizations/{az['id']}/approve", headers=world["h"]["mgr2"], json={}).status_code == 409


def test_testers_only_see_their_own_requests(client, world, monkeypatch):
    a = _verified(client, world["h"]["mgr"], monkeypatch)
    mine = client.post(f"{API}/scan-authorizations", headers=world["h"]["tester"], json=_req(a["id"])).json()
    theirs = client.post(f"{API}/scan-authorizations", headers=world["h"]["tester2"], json=_req(a["id"])).json()
    ids = {x["id"] for x in client.get(f"{API}/scan-authorizations", headers=world["h"]["tester"]).json()}
    assert ids == {mine["id"]}
    assert client.get(f"{API}/scan-authorizations/{theirs['id']}", headers=world["h"]["tester"]).status_code == 404
    assert {x["id"] for x in client.get(f"{API}/scan-authorizations", headers=world["h"]["mgr"]).json()} == {mine["id"], theirs["id"]}
    assert client.get(f"{API}/scan-authorizations", headers=world["h"]["viewer"]).status_code == 403


def test_cancel_rules(client, world, monkeypatch):
    a = _verified(client, world["h"]["mgr"], monkeypatch)
    t = world["h"]["tester"]
    az = client.post(f"{API}/scan-authorizations", headers=t, json=_req(a["id"])).json()
    assert client.post(f"{API}/scan-authorizations/{az['id']}/cancel", headers=world["h"]["tester2"], json={}).status_code == 404
    client.post(f"{API}/scan-authorizations/{az['id']}/approve", headers=world["h"]["mgr"], json={})
    assert client.post(f"{API}/scan-authorizations/{az['id']}/cancel", headers=t, json={}).status_code == 403  # requester can't withdraw an approved one
    r = client.post(f"{API}/scan-authorizations/{az['id']}/cancel", headers=world["h"]["mgr"], json={"note": "Change freeze"})
    assert r.json()["status"] == "cancelled"
    az2 = client.post(f"{API}/scan-authorizations", headers=t, json=_req(a["id"])).json()
    assert client.post(f"{API}/scan-authorizations/{az2['id']}/cancel", headers=t, json={}).json()["status"] == "cancelled"


def test_policy_tightened_after_request_blocks_approval(client, world, monkeypatch):
    a = _verified(client, world["h"]["mgr"], monkeypatch)
    az = client.post(f"{API}/scan-authorizations", headers=world["h"]["tester"], json=_req(a["id"])).json()
    client.put(f"{API}/companies/me/policy", headers=world["h"]["admin"], json={"require_mfa": False, "max_requests_per_second": 5, "allowed_methods": ["tls_audit"]})
    assert client.post(f"{API}/scan-authorizations/{az['id']}/approve", headers=world["h"]["mgr"], json={}).status_code == 409


def test_revoke_and_retire_cancel_open_authorizations(client, world, monkeypatch, db):
    h, t = world["h"]["mgr"], world["h"]["tester"]
    a = _verified(client, h, monkeypatch)
    az = client.post(f"{API}/scan-authorizations", headers=t, json=_req(a["id"])).json()
    client.post(f"{API}/scan-authorizations/{az['id']}/approve", headers=world["h"]["mgr2"], json={})
    r = client.post(f"{API}/assets/{a['id']}/verification/revoke", headers=h)
    assert r.json()["authorization_status"] == "revoked"
    assert client.get(f"{API}/scan-authorizations/{az['id']}", headers=h).json()["status"] == "cancelled"
    assert client.post(f"{API}/scan-authorizations", headers=t, json=_req(a["id"])).status_code == 409

    # retire / restore: restoring never brings back verification
    b = _verified(client, h, monkeypatch, "two.example.com")
    assert client.post(f"{API}/assets/{b['id']}/retire", headers=h).json()["retired"] is True
    assert b["id"] not in {x["id"] for x in client.get(f"{API}/assets", headers=h).json()}
    assert client.post(f"{API}/scan-authorizations", headers=t, json=_req(b["id"], authorized_ranges=["two.example.com"])).status_code == 409
    back = client.post(f"{API}/assets/{b['id']}/restore", headers=h).json()
    assert back["retired"] is False and back["authorization_status"] == "unverified"


def test_authorization_gate_for_scanners(client, world, monkeypatch, db):
    h = world["h"]["mgr"]
    a = _verified(client, h, monkeypatch)
    az_id = client.post(f"{API}/scan-authorizations", headers=world["h"]["tester"], json=_req(a["id"])).json()["id"]
    az, asset = db.get(ScanAuthorization, uuid.UUID(az_id)), db.get(Asset, uuid.UUID(a["id"]))
    assert authorization_usable(az, asset)[0] is False  # requested, not approved
    client.post(f"{API}/scan-authorizations/{az_id}/approve", headers=world["h"]["mgr2"], json={})
    db.refresh(az); db.refresh(asset)
    assert authorization_usable(az, asset) == (True, "ok")
    assert authorization_usable(az, asset, utcnow() + timedelta(days=2))[0] is False          # window over
    assert authorization_usable(az, asset, utcnow() - timedelta(days=1))[0] is False          # not started
    asset.authorization_status = AuthzStatus.revoked
    assert authorization_usable(az, asset)[0] is False
    asset.authorization_status = AuthzStatus.verified
    other = Asset(organization_id=asset.organization_id, name="o", asset_type=asset.asset_type, target="o.example.com", authorization_status=AuthzStatus.verified)
    db.add(other); db.flush()
    assert authorization_usable(az, other)[0] is False                                         # wrong asset
    listed = client.get(f"{API}/scan-authorizations", headers=h).json()[0]
    assert listed["effective_status"] == "approved"


def test_dashboard_counts_exclude_retired(client, world, monkeypatch):
    h = world["h"]["mgr"]
    a = _asset(client, h)
    _asset(client, h, "b.example.com")
    client.post(f"{API}/assets/{a['id']}/retire", headers=h)
    assert client.get(f"{API}/dashboard", headers=h).json()["sections"]["assets"]["total"] == 1


def test_request_form_options_follow_policy(client, world):
    o = client.get(f"{API}/scan-authorizations/options", headers=world["h"]["tester"]).json()
    assert o["max_window_days"] == 30 and "port_scan" in o["allowed_methods"]
    client.put(f"{API}/companies/me/policy", headers=world["h"]["admin"], json={"require_mfa": False, "max_requests_per_second": 2, "allowed_methods": ["tls_audit"]})
    o = client.get(f"{API}/scan-authorizations/options", headers=world["h"]["tester"]).json()
    assert o["allowed_methods"] == ["tls_audit"] and o["max_requests_per_second"] == 2
    assert client.get(f"{API}/scan-authorizations/options", headers=world["h"]["viewer"]).status_code == 403
