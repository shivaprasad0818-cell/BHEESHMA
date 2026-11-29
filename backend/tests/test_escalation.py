"""Privilege-escalation prevention."""
import pytest

from app.authz.permissions import DEFAULT_TENANT_CEILING, ROLE_PERMISSIONS, can_assign

API = "/api/v1"


@pytest.fixture
def org(make_org):
    return make_org("Acme")


def _create(client, h, role, email="new@acme.example.com"):
    return client.post(f"{API}/users", headers=h, json={"email": email, "full_name": "New User", "role": role})


def test_company_admin_cannot_create_peer_or_super_admin(client, auth, org, make_user, outbox):
    make_user(org, "company_admin", "a@acme.example.com")
    h = auth("a@acme.example.com")
    assert _create(client, h, "company_admin").status_code == 403
    assert _create(client, h, "super_admin").status_code == 403
    assert _create(client, h, "security_manager").status_code == 201


def test_super_admin_cannot_mint_another_super_admin_via_api(client, auth, super_admin, org, outbox):
    h = auth("root@bheeshma.example.com")
    r = client.post(f"{API}/users", headers=h, json={
        "email": "s2@acme.example.com", "full_name": "Second Root", "role": "super_admin", "organization_id": str(org.id)})
    assert r.status_code == 403


def test_cannot_change_own_role_or_status(client, auth, org, make_user):
    me = make_user(org, "company_admin", "a@acme.example.com")
    h = auth("a@acme.example.com")
    assert client.put(f"{API}/users/{me.id}/role", headers=h, json={"role": "viewer"}).status_code == 403
    assert client.patch(f"{API}/users/{me.id}", headers=h, json={"is_active": False}).status_code == 403


def test_cannot_manage_peer_company_admin(client, auth, org, make_user):
    make_user(org, "company_admin", "a@acme.example.com")
    peer = make_user(org, "company_admin", "peer@acme.example.com")
    h = auth("a@acme.example.com")
    assert client.patch(f"{API}/users/{peer.id}", headers=h, json={"is_active": False}).status_code == 403
    assert client.put(f"{API}/users/{peer.id}/role", headers=h, json={"role": "viewer"}).status_code == 403


def test_cannot_promote_user_to_company_admin(client, auth, org, make_user):
    make_user(org, "company_admin", "a@acme.example.com")
    target = make_user(org, "security_manager", "m@acme.example.com")
    r = client.put(f"{API}/users/{target.id}/role", headers=auth("a@acme.example.com"), json={"role": "company_admin"})
    assert r.status_code == 403


def test_super_admin_ceiling_limits_what_company_admin_can_assign(client, auth, make_org, make_user, outbox):
    ceiling = [p for p in DEFAULT_TENANT_CEILING if p != "scan.execute"]  # manager & tester need this
    org = make_org("Capped", ceiling=ceiling)
    make_user(org, "company_admin", "a@capped.example.com")
    h = auth("a@capped.example.com")
    assert _create(client, h, "security_manager", "m@capped.example.com").status_code == 403
    assert _create(client, h, "penetration_tester", "t@capped.example.com").status_code == 403
    assert _create(client, h, "viewer", "v@capped.example.com").status_code == 201


def test_role_change_down_and_sideways_within_rules(client, auth, org, make_user):
    make_user(org, "company_admin", "a@acme.example.com")
    target = make_user(org, "security_manager", "m@acme.example.com")
    r = client.put(f"{API}/users/{target.id}/role", headers=auth("a@acme.example.com"), json={"role": "security_analyst"})
    assert r.status_code == 200 and r.json()["role"] == "security_analyst"


def test_last_company_admin_is_protected(client, auth, org, make_user, super_admin):
    only = make_user(org, "company_admin", "a@acme.example.com")
    h = auth("root@bheeshma.example.com")
    assert client.patch(f"{API}/users/{only.id}", headers=h, json={"is_active": False}).status_code == 409
    assert client.put(f"{API}/users/{only.id}/role", headers=h, json={"role": "viewer"}).status_code == 409
    make_user(org, "company_admin", "b@acme.example.com")
    assert client.patch(f"{API}/users/{only.id}", headers=h, json={"is_active": False}).status_code == 200


def test_deactivation_kills_live_sessions(client, auth, org, make_user):
    make_user(org, "company_admin", "a@acme.example.com")
    target = make_user(org, "viewer", "v@acme.example.com")
    victim_h = auth("v@acme.example.com")
    client.patch(f"{API}/users/{target.id}", headers=auth("a@acme.example.com"), json={"is_active": False})
    assert client.get(f"{API}/auth/me", headers=victim_h).status_code == 401


def test_role_change_takes_effect_immediately(client, auth, org, make_user):
    make_user(org, "company_admin", "a@acme.example.com")
    target = make_user(org, "security_manager", "m@acme.example.com")
    th = auth("m@acme.example.com")
    assert "scan.approve" in client.get(f"{API}/auth/me", headers=th).json()["permissions"]
    client.put(f"{API}/users/{target.id}/role", headers=auth("a@acme.example.com"), json={"role": "viewer"})
    assert "scan.approve" not in client.get(f"{API}/auth/me", headers=th).json()["permissions"]


def test_admin_cannot_see_invite_link(client, auth, org, make_user, outbox):
    make_user(org, "company_admin", "a@acme.example.com")
    r = _create(client, auth("a@acme.example.com"), "viewer")
    assert "token" not in r.text and len(outbox) == 1 and outbox[0][0] == "new@acme.example.com"


def test_can_assign_never_allows_equal_or_higher_roles():
    from app.authz.permissions import ROLE_LEVELS
    full = set(DEFAULT_TENANT_CEILING)
    for assigner, a_level in ROLE_LEVELS.items():
        for target, t_level in ROLE_LEVELS.items():
            if t_level <= a_level:
                assert can_assign(assigner, target, full) is False, (assigner, target)


def test_can_assign_blocks_platform_only_roles_for_tenants():
    assert can_assign("company_admin", "super_admin", set(DEFAULT_TENANT_CEILING)) is False
