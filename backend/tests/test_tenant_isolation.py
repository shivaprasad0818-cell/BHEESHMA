"""Negative tests: one company must never see or touch another company's data."""
import uuid

import pytest

API = "/api/v1"


@pytest.fixture
def two_tenants(make_org, make_user):
    a, b = make_org("Alpha"), make_org("Bravo")
    return {
        "a_admin": make_user(a, "company_admin", "admin@alpha.example.com"),
        "a_viewer": make_user(a, "viewer", "viewer@alpha.example.com"),
        "b_admin": make_user(b, "company_admin", "admin@bravo.example.com"),
        "b_viewer": make_user(b, "viewer", "viewer@bravo.example.com"),
        "a": a, "b": b,
    }


def test_user_list_only_contains_own_company(client, auth, two_tenants):
    rows = client.get(f"{API}/users", headers=auth("admin@alpha.example.com")).json()
    assert {r["email"] for r in rows} == {"admin@alpha.example.com", "viewer@alpha.example.com"}


def test_organization_id_query_param_cannot_widen_scope(client, auth, two_tenants):
    rows = client.get(f"{API}/users", headers=auth("admin@alpha.example.com"),
                      params={"organization_id": str(two_tenants["b"].id)}).json()
    assert all(r["email"].endswith("@alpha.example.com") for r in rows)
    rows = client.get(f"{API}/audit", headers=auth("admin@alpha.example.com"),
                      params={"organization_id": str(two_tenants["b"].id)}).json()
    assert all(r["organization_id"] == str(two_tenants["a"].id) for r in rows)


def test_cross_tenant_user_access_is_404_everywhere(client, auth, two_tenants, outbox):
    h = auth("admin@alpha.example.com")
    victim = two_tenants["b_viewer"].id
    assert client.get(f"{API}/users/{victim}", headers=h).status_code == 404
    assert client.get(f"{API}/users/{victim}/login-history", headers=h).status_code == 404
    assert client.patch(f"{API}/users/{victim}", headers=h, json={"is_active": False}).status_code == 404
    assert client.put(f"{API}/users/{victim}/role", headers=h, json={"role": "security_manager"}).status_code == 404
    assert client.post(f"{API}/users/{victim}/reset-password", headers=h).status_code == 404
    # Same response as a user that does not exist at all: no existence leak.
    assert client.get(f"{API}/users/{uuid.uuid4()}", headers=h).status_code == 404


def test_cannot_create_user_in_another_company(client, auth, two_tenants, outbox):
    r = client.post(f"{API}/users", headers=auth("admin@alpha.example.com"), json={
        "email": "x@bravo.example.com", "full_name": "Intruder", "role": "viewer",
        "organization_id": str(two_tenants["b"].id)})
    assert r.status_code == 403


def test_victim_account_untouched_after_attacks(client, auth, two_tenants, db):
    h = auth("admin@alpha.example.com")
    victim = two_tenants["b_viewer"]
    client.patch(f"{API}/users/{victim.id}", headers=h, json={"is_active": False, "full_name": "Pwned"})
    client.put(f"{API}/users/{victim.id}/role", headers=h, json={"role": "security_manager"})
    db.refresh(victim)
    assert victim.is_active is True and victim.full_name != "Pwned"
    me = client.get(f"{API}/auth/me", headers=auth("viewer@bravo.example.com")).json()
    assert me["role"] == "viewer"


def test_audit_trail_is_tenant_scoped(client, auth, two_tenants):
    auth("admin@bravo.example.com")  # generates Bravo audit rows
    rows = client.get(f"{API}/audit", headers=auth("admin@alpha.example.com")).json()
    assert rows and all(r["organization_id"] == str(two_tenants["a"].id) for r in rows)


def test_super_admin_sees_all_tenants(client, auth, super_admin, two_tenants):
    h = auth("root@bheeshma.example.com")
    emails = {r["email"] for r in client.get(f"{API}/users", headers=h).json()}
    assert {"admin@alpha.example.com", "admin@bravo.example.com"} <= emails
    only_b = client.get(f"{API}/users", headers=h, params={"organization_id": str(two_tenants["b"].id)}).json()
    assert {r["email"] for r in only_b} == {"admin@bravo.example.com", "viewer@bravo.example.com"}


def test_token_cannot_be_reused_after_org_suspended(client, auth, two_tenants, db):
    h = auth("admin@alpha.example.com")
    two_tenants["a"].status = "suspended"
    db.commit()
    assert client.get(f"{API}/users", headers=h).status_code == 403
