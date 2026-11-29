import re

import pytest
from sqlalchemy import select

from app.core.security import utcnow
from app.models.models import (
    Asset, AssetType, AuditLog, Organization, OrgStatus, ScanAuthorization, ScanJob, ScanStatus, User,
)
from tests.conftest import PASSWORD

API = "/api/v1"
ROOT = "root@bheeshma.example.com"


def _token(outbox, to):
    body = next(b for (t, _, b) in reversed(outbox) if t == to)
    return re.search(r"token=([\w\-.]+)", body).group(1)


def _new_company(client, h, name="Globex", plan="trial", admin="boss@globex.example.com"):
    return client.post(f"{API}/companies", headers=h, json={
        "name": name, "contact_email": "it@globex.example.com", "plan": plan,
        "admin_email": admin, "admin_full_name": "Gloria Boss"})


# ---- creation and onboarding -------------------------------------------------------
def test_super_admin_creates_company_and_admin_can_onboard(client, auth, login, super_admin, outbox):
    r = _new_company(client, auth(ROOT))
    assert r.status_code == 201
    body = r.json()
    assert body["status"] == "active" and body["subscription"]["plan"] == "trial"
    assert body["subscription"]["max_users"] == 5 and body["invitation_sent"] is True
    # The invited admin sets a password via the emailed link, then signs in.
    new_pw = "Welc0me!Globex#2026"
    tok = _token(outbox, "boss@globex.example.com")
    assert client.post(f"{API}/auth/reset-password", json={"token": tok, "new_password": new_pw}).status_code == 200
    r = login("boss@globex.example.com", new_pw)
    assert r.status_code == 200 and r.json()["user"]["role"] == "company_admin"


def test_creation_requires_email_config_and_unique_name(client, auth, super_admin, outbox):
    h = auth(ROOT)
    assert _new_company(client, h).status_code == 201
    assert _new_company(client, h, admin="other@globex.example.com").status_code == 409  # name taken
    assert _new_company(client, h, name="Other", plan="platinum", admin="x@x.example.com").status_code == 422


def test_creation_reports_missing_email_configuration(client, auth, super_admin):
    r = _new_company(client, auth(ROOT))  # no outbox fixture: SMTP not configured
    assert r.status_code == 503 and r.json()["code"] == "not_configured"


# ---- registration approval flow -----------------------------------------------------
def _register(client, outbox, name="Initech", email="ann@initech.example.com"):
    r = client.post(f"{API}/auth/register", json={
        "company_name": name, "full_name": "Ann Admin", "email": email, "password": PASSWORD})
    assert r.status_code == 201
    client.post(f"{API}/auth/verify-email", json={"token": _token(outbox, email)})
    return db_org(name)


def db_org(name):
    from app.db.session import SessionLocal
    with SessionLocal() as s:
        return s.scalar(select(Organization).where(Organization.name == name)).id


def test_approve_flow_creates_subscription_and_notifies(client, auth, login, super_admin, outbox):
    org_id = _register(client, outbox)
    h = auth(ROOT)
    assert client.get(f"{API}/companies", headers=h, params={"status": "pending"}).json()[0]["name"] == "Initech"
    assert login("ann@initech.example.com").status_code == 403
    r = client.post(f"{API}/companies/{org_id}/approve", headers=h, json={"plan": "standard", "max_users": 7})
    assert r.status_code == 200
    sub = r.json()["subscription"]
    assert (sub["plan"], sub["max_users"], sub["max_assets"]) == ("standard", 7, 50)  # override + template
    assert any(t == "ann@initech.example.com" and "approved" in subj for (t, subj, _) in outbox)
    assert login("ann@initech.example.com").status_code == 200
    assert client.post(f"{API}/companies/{org_id}/approve", headers=h, json={}).status_code == 409  # already active


def test_reject_flow(client, auth, login, super_admin, outbox):
    org_id = _register(client, outbox)
    h = auth(ROOT)
    assert client.post(f"{API}/companies/{org_id}/reject", headers=h, json={"reason": "x"}).status_code == 422
    r = client.post(f"{API}/companies/{org_id}/reject", headers=h, json={"reason": "Could not verify company"})
    assert r.status_code == 200 and r.json()["status"] == "rejected"
    r = login("ann@initech.example.com")
    assert r.status_code == 403 and "rejected" in r.json()["detail"]
    assert client.post(f"{API}/companies/{org_id}/approve", headers=h, json={}).status_code == 409


# ---- suspend / activate / deactivate ---------------------------------------------------
def test_suspend_blocks_live_sessions_and_activate_restores(client, auth, login, super_admin, make_org, make_user):
    org = make_org("Acme")
    make_user(org, "viewer", "v@acme.example.com")
    vh = auth("v@acme.example.com")
    h = auth(ROOT)
    r = client.post(f"{API}/companies/{org.id}/suspend", headers=h, json={"reason": "Non-payment"})
    assert r.status_code == 200 and r.json()["status"] == "suspended"
    assert client.get(f"{API}/auth/me", headers=vh).status_code == 401  # sessions revoked
    assert login("v@acme.example.com").status_code == 403
    assert client.post(f"{API}/companies/{org.id}/activate", headers=h).status_code == 200
    assert login("v@acme.example.com").status_code == 200


def test_invalid_transitions_rejected(client, auth, super_admin, make_org):
    org = make_org("Acme")
    h = auth(ROOT)
    assert client.post(f"{API}/companies/{org.id}/activate", headers=h).status_code == 409  # already active
    client.post(f"{API}/companies/{org.id}/deactivate", headers=h)
    assert client.post(f"{API}/companies/{org.id}/suspend", headers=h).status_code == 409


def test_activate_requires_subscription(client, auth, super_admin, make_org):
    org = make_org("NoSub", status=OrgStatus.suspended, subscribed=False)
    assert client.post(f"{API}/companies/{org.id}/activate", headers=auth(ROOT)).status_code == 409


# ---- delete safeguards --------------------------------------------------------------------
def test_delete_safeguards(client, auth, login, super_admin, make_org, make_user, db):
    org = make_org("Acme")
    user = make_user(org, "company_admin", "a@acme.example.com")
    h = auth(ROOT)
    assert client.delete(f"{API}/companies/{org.id}", headers=h, params={"confirm_name": "Acme"}).status_code == 409  # active
    client.post(f"{API}/companies/{org.id}/deactivate", headers=h)
    assert client.delete(f"{API}/companies/{org.id}", headers=h, params={"confirm_name": "acme"}).status_code == 422
    # A queued scan blocks deletion.
    asset = Asset(organization_id=org.id, name="web", asset_type=AssetType.domain, target="acme.example.com")
    db.add(asset); db.flush()
    authz = ScanAuthorization(organization_id=org.id, asset_id=asset.id, requested_by=user.id,
                              authorized_ranges=["acme.example.com"], allowed_methods=["port_scan"],
                              window_start=utcnow(), window_end=utcnow())
    db.add(authz); db.flush()
    job = ScanJob(organization_id=org.id, asset_id=asset.id, authorization_id=authz.id, created_by=user.id,
                  module="network", profile="safe", status=ScanStatus.running)
    db.add(job); db.commit()
    assert client.delete(f"{API}/companies/{org.id}", headers=h, params={"confirm_name": "Acme"}).status_code == 409
    job.status = ScanStatus.completed
    db.commit()
    r = client.delete(f"{API}/companies/{org.id}", headers=h, params={"confirm_name": "Acme"})
    assert r.status_code == 200
    db.expire_all()
    assert db.get(Organization, org.id).status == OrgStatus.deleted and db.get(Organization, org.id).deleted_at
    assert db.get(User, user.id).is_active is False
    assert db.scalar(select(Asset).where(Asset.organization_id == org.id)) is not None  # data retained
    assert client.post(f"{API}/companies/{org.id}/activate", headers=h).status_code == 409  # terminal
    r = login("a@acme.example.com")
    assert r.status_code == 403 and "deactivated" in r.json()["detail"]


# ---- ceiling, subscription, limits ----------------------------------------------------------
def test_ceiling_update_validated_and_takes_effect(client, auth, super_admin, make_org, make_user):
    org = make_org("Acme")
    make_user(org, "company_admin", "a@acme.example.com")
    ah, h = auth("a@acme.example.com"), auth(ROOT)
    assert client.patch(f"{API}/companies/{org.id}", headers=h, json={"permission_ceiling": ["nope.x"]}).status_code == 422
    assert client.patch(f"{API}/companies/{org.id}", headers=h,
                        json={"permission_ceiling": ["company.create"]}).status_code == 422  # platform-only
    from app.authz.permissions import DEFAULT_TENANT_CEILING
    narrowed = [p for p in DEFAULT_TENANT_CEILING if p != "report.generate"]
    assert client.patch(f"{API}/companies/{org.id}", headers=h, json={"permission_ceiling": narrowed}).status_code == 200
    assert "report.generate" not in client.get(f"{API}/auth/me", headers=ah).json()["permissions"]


def test_user_limit_enforced_and_raised_by_super_admin(client, auth, super_admin, make_org, make_user, outbox):
    org = make_org("Acme")
    h = auth(ROOT)
    client.put(f"{API}/companies/{org.id}/subscription", headers=h, json={"plan": "trial", "max_users": 2})
    make_user(org, "company_admin", "a@acme.example.com")
    ah = auth("a@acme.example.com")
    mk = lambda e: client.post(f"{API}/users", headers=ah, json={"email": e, "full_name": "Some One", "role": "viewer"})
    assert mk("v1@acme.example.com").status_code == 201
    assert mk("v2@acme.example.com").status_code == 409  # 2 of 2 used
    client.put(f"{API}/companies/{org.id}/subscription", headers=h, json={"plan": "trial", "max_users": 3})
    assert mk("v2@acme.example.com").status_code == 201


def test_no_subscription_means_nothing_can_be_created(client, auth, make_org, make_user, outbox):
    org = make_org("Bare", subscribed=False)
    make_user(org, "company_admin", "a@bare.example.com")
    r = client.post(f"{API}/users", headers=auth("a@bare.example.com"),
                    json={"email": "v@bare.example.com", "full_name": "Some One", "role": "viewer"})
    assert r.status_code == 409 and "subscription" in r.json()["detail"]


def test_subscription_change_closes_previous(client, auth, super_admin, make_org, db):
    org = make_org("Acme")
    h = auth(ROOT)
    r = client.put(f"{API}/companies/{org.id}/subscription", headers=h, json={"plan": "enterprise"})
    assert r.status_code == 200 and r.json()["subscription"]["plan"] == "enterprise"
    from app.models.models import Subscription
    subs = db.scalars(select(Subscription).where(Subscription.organization_id == org.id)).all()
    assert sum(1 for s in subs if s.ends_at is None) == 1


# ---- administrators ----------------------------------------------------------------------------
def test_assign_administrator_existing_and_new(client, auth, super_admin, make_org, make_user, outbox):
    org, other = make_org("Acme"), make_org("Other")
    make_user(org, "company_admin", "a@acme.example.com")
    mgr = make_user(org, "security_manager", "m@acme.example.com")
    stranger = make_user(other, "viewer", "s@other.example.com")
    h = auth(ROOT)
    assert client.post(f"{API}/companies/{org.id}/administrators", headers=h, json={"user_id": str(mgr.id)}).json()["role"] == "company_admin"
    assert client.post(f"{API}/companies/{org.id}/administrators", headers=h, json={"user_id": str(stranger.id)}).status_code == 404
    r = client.post(f"{API}/companies/{org.id}/administrators", headers=h,
                    json={"email": "new@acme.example.com", "full_name": "New Admin"})
    assert r.status_code == 201 and r.json()["invitation_sent"] is True
    assert client.post(f"{API}/companies/{org.id}/administrators", headers=h, json={"email": "x@acme.example.com"}).status_code == 422


# ---- tenant access control -------------------------------------------------------------------------
@pytest.mark.parametrize("method,path,body", [
    ("post", "/companies", {"name": "Evil", "contact_email": "e@e.example.com", "admin_email": "e@e.example.com", "admin_full_name": "Eve Evil"}),
    ("patch", "/companies/{own}", {"name": "Renamed"}),
    ("post", "/companies/{own}/approve", {}),
    ("post", "/companies/{own}/suspend", {}),
    ("post", "/companies/{own}/deactivate", {}),
    ("put", "/companies/{own}/subscription", {"plan": "enterprise"}),
    ("post", "/companies/{own}/administrators", {"email": "z@acme.example.com", "full_name": "Zed Zed"}),
    ("get", "/platform/overview", None),
])
def test_company_admin_cannot_use_platform_operations(client, auth, make_org, make_user, method, path, body, outbox):
    org = make_org("Acme")
    make_user(org, "company_admin", "a@acme.example.com")
    r = getattr(client, method)(f"{API}{path.format(own=org.id)}", headers=auth("a@acme.example.com"),
                                **({"json": body} if body is not None else {}))
    assert r.status_code == 403


def test_company_admin_cannot_delete_own_company(client, auth, make_org, make_user):
    org = make_org("Acme")
    make_user(org, "company_admin", "a@acme.example.com")
    assert client.delete(f"{API}/companies/{org.id}", headers=auth("a@acme.example.com"),
                         params={"confirm_name": "Acme"}).status_code == 403


def test_company_views_are_tenant_scoped(client, auth, make_org, make_user, super_admin):
    a, b = make_org("Alpha"), make_org("Bravo")
    make_user(a, "company_admin", "a@alpha.example.com")
    make_user(b, "company_admin", "b@bravo.example.com")
    ah = auth("a@alpha.example.com")
    assert client.get(f"{API}/companies/{a.id}", headers=ah).json()["name"] == "Alpha"
    assert client.get(f"{API}/companies/{b.id}", headers=ah).status_code == 404
    assert client.get(f"{API}/companies/{b.id}/stats", headers=ah).status_code == 404
    assert [c["name"] for c in client.get(f"{API}/companies", headers=ah).json()] == ["Alpha"]
    assert client.get(f"{API}/companies/me", headers=ah).json()["name"] == "Alpha"
    assert len(client.get(f"{API}/companies", headers=auth(ROOT)).json()) == 2


@pytest.mark.parametrize("role", ["security_manager", "penetration_tester", "security_analyst", "viewer"])
def test_lower_roles_cannot_see_company_data(client, auth, make_org, make_user, role):
    org = make_org("Acme")
    make_user(org, role, "u@acme.example.com")
    h = auth("u@acme.example.com")
    assert client.get(f"{API}/companies/me", headers=h).status_code == 403
    assert client.get(f"{API}/companies/{org.id}", headers=h).status_code == 403
    assert client.put(f"{API}/companies/me/policy", headers=h, json={"require_mfa": True}).status_code == 403


# ---- stats and overview ---------------------------------------------------------------------------
def test_company_stats_and_platform_overview(client, auth, super_admin, make_org, make_user, db):
    org = make_org("Acme")
    make_user(org, "company_admin", "a@acme.example.com")
    make_user(org, "viewer", "v@acme.example.com")
    make_org("Pending Inc", status=OrgStatus.pending)
    stats = client.get(f"{API}/companies/{org.id}/stats", headers=auth("a@acme.example.com")).json()
    assert stats["users_by_role"] == {"company_admin": 1, "viewer": 1} and stats["assets"] == 0
    ov = client.get(f"{API}/platform/overview", headers=auth(ROOT)).json()
    assert ov["companies"]["total"] == 2 and ov["companies"]["active"] == 1 and ov["companies"]["pending"] == 1
    assert ov["users"]["total"] == 3 and ov["vulnerabilities"]["critical"] == 0


# ---- security policy -------------------------------------------------------------------------------
def test_policy_validation_and_mfa_flag(client, auth, login, make_org, make_user):
    org = make_org("Acme")
    make_user(org, "company_admin", "a@acme.example.com")
    make_user(org, "viewer", "v@acme.example.com")
    h = auth("a@acme.example.com")
    assert client.put(f"{API}/companies/me/policy", headers=h, json={"allowed_methods": ["sql_exploit"]}).status_code == 422
    assert client.put(f"{API}/companies/me/policy", headers=h, json={"allowed_methods": []}).status_code == 422
    assert client.put(f"{API}/companies/me/policy", headers=h, json={"max_requests_per_second": 5000}).status_code == 422
    r = client.put(f"{API}/companies/me/policy", headers=h, json={
        "require_mfa": True, "max_requests_per_second": 5, "allowed_methods": ["port_scan", "tls_audit"]})
    assert r.status_code == 200 and client.get(f"{API}/companies/me/policy", headers=h).json()["max_requests_per_second"] == 5
    assert login("v@acme.example.com").json()["mfa_setup_required"] is True


# ---- audit ---------------------------------------------------------------------------------------------
def test_company_lifecycle_is_audited(client, auth, super_admin, make_org, db):
    org = make_org("Acme")
    h = auth(ROOT)
    client.post(f"{API}/companies/{org.id}/suspend", headers=h, json={"reason": "audit test"})
    client.patch(f"{API}/companies/{org.id}", headers=h, json={"legal_name": "Acme Ltd"})
    rows = {r.action: r for r in db.scalars(select(AuditLog).where(AuditLog.organization_id == org.id))}
    assert {"company.suspended", "company.updated"} <= set(rows)
    assert rows["company.suspended"].detail == {"reason": "audit test"}
    assert rows["company.suspended"].actor_id == super_admin.id
