import pytest

from app.authz.permissions import DEFAULT_TENANT_CEILING, PERMISSIONS, PLATFORM_ONLY, ROLE_PERMISSIONS
from tests.conftest import PASSWORD

API = "/api/v1"
TENANT_ROLES = ["company_admin", "security_manager", "penetration_tester", "security_analyst", "viewer"]


@pytest.mark.parametrize("role", TENANT_ROLES)
def test_effective_permissions_match_matrix(client, auth, make_org, make_user, role):
    make_user(make_org("Acme"), role, "u@acme.example.com")
    me = client.get(f"{API}/auth/me", headers=auth("u@acme.example.com")).json()
    assert set(me["permissions"]) == ROLE_PERMISSIONS[role]
    assert not set(me["permissions"]) & PLATFORM_ONLY


def test_super_admin_has_every_permission_and_platform_dashboard(client, auth, super_admin):
    me = client.get(f"{API}/auth/me", headers=auth("root@bheeshma.example.com")).json()
    assert set(me["permissions"]) == set(PERMISSIONS) and me["dashboard"] == "/admin"


@pytest.mark.parametrize("role,dash", [("security_manager", "/manager"), ("penetration_tester", "/tester"),
                                       ("security_analyst", "/analyst"), ("viewer", "/client")])
def test_role_based_dashboard_redirection(login, make_org, make_user, role, dash):
    make_user(make_org("Acme"), role, "u@acme.example.com")
    assert login("u@acme.example.com").json()["user"]["dashboard"] == dash


@pytest.mark.parametrize("role", ["security_manager", "penetration_tester", "security_analyst", "viewer"])
def test_roles_without_permission_get_403_on_user_and_audit_apis(client, auth, make_org, make_user, role, outbox):
    org = make_org("Acme")
    victim = make_user(org, "viewer", "victim@acme.example.com")
    make_user(org, role, "u@acme.example.com")
    h = auth("u@acme.example.com")
    assert client.get(f"{API}/users", headers=h).status_code == 403
    assert client.get(f"{API}/audit", headers=h).status_code == 403
    body = {"email": "new@acme.example.com", "full_name": "New User", "role": "viewer"}
    assert client.post(f"{API}/users", headers=h, json=body).status_code == 403
    assert client.patch(f"{API}/users/{victim.id}", headers=h, json={"is_active": False}).status_code == 403
    assert client.put(f"{API}/users/{victim.id}/role", headers=h, json={"role": "security_analyst"}).status_code == 403


def test_org_ceiling_removes_permissions_live(client, auth, make_org, make_user, db):
    org = make_org("Acme")
    make_user(org, "company_admin", "a@acme.example.com")
    h = auth("a@acme.example.com")
    assert client.get(f"{API}/audit", headers=h).status_code == 200
    org.permission_ceiling = [p for p in DEFAULT_TENANT_CEILING if p != "audit.view"]
    db.commit()
    assert client.get(f"{API}/audit", headers=h).status_code == 403  # no re-login needed


def test_empty_ceiling_denies_everything(client, auth, make_org, make_user):
    make_user(make_org("Acme", ceiling=[]), "company_admin", "a@acme.example.com")
    h = auth("a@acme.example.com")
    assert client.get(f"{API}/users", headers=h).status_code == 403


def test_denials_are_audited(client, auth, make_org, make_user, db):
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    client.get(f"{API}/users", headers=auth("v@acme.example.com"))
    from sqlalchemy import select
    from app.models.models import AuditLog
    row = db.scalar(select(AuditLog).where(AuditLog.action == "authz.denied"))
    assert row is not None and row.outcome == "denied"
