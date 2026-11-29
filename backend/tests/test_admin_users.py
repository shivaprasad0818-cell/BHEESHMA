from datetime import timedelta

from app.core.security import utcnow

API = "/api/v1"
ROOT = "root@bheeshma.example.com"


def _seed(make_org, make_user):
    a, b = make_org("Alpha"), make_org("Bravo")
    users = {
        "a_admin": make_user(a, "company_admin", "admin@alpha.example.com"),
        "a_mgr": make_user(a, "security_manager", "maria@alpha.example.com"),
        "a_view": make_user(a, "viewer", "victor@alpha.example.com"),
        "b_admin": make_user(b, "company_admin", "admin@bravo.example.com"),
        "b_view": make_user(b, "viewer", "victor@bravo.example.com"),
    }
    return a, b, users


def _emails(resp):
    return sorted(u["email"] for u in resp.json())


def test_platform_user_search_and_filters(client, auth, super_admin, make_org, make_user, db):
    a, b, users = _seed(make_org, make_user)
    h = auth(ROOT)
    assert _emails(client.get(f"{API}/users", headers=h, params={"q": "victor"})) == [
        "victor@alpha.example.com", "victor@bravo.example.com"]
    assert _emails(client.get(f"{API}/users", headers=h, params={"q": "MARIA"})) == ["maria@alpha.example.com"]
    assert _emails(client.get(f"{API}/users", headers=h, params={"role": "company_admin"})) == [
        "admin@alpha.example.com", "admin@bravo.example.com"]
    assert _emails(client.get(f"{API}/users", headers=h, params={"q": "victor", "organization_id": str(b.id)})) == [
        "victor@bravo.example.com"]
    users["a_view"].is_active = False
    db.commit()
    assert _emails(client.get(f"{API}/users", headers=h, params={"is_active": "false"})) == ["victor@alpha.example.com"]
    assert client.get(f"{API}/users", headers=h, params={"q": "%"}).json() == []  # wildcard is escaped


def test_locked_filter(client, auth, super_admin, make_org, make_user, db):
    _, _, users = _seed(make_org, make_user)
    users["a_view"].locked_until = utcnow() + timedelta(minutes=10)
    users["b_view"].locked_until = utcnow() - timedelta(minutes=10)  # lock already expired
    db.commit()
    h = auth(ROOT)
    assert _emails(client.get(f"{API}/users", headers=h, params={"locked": "true"})) == ["victor@alpha.example.com"]
    assert "victor@bravo.example.com" in _emails(client.get(f"{API}/users", headers=h, params={"locked": "false"}))


def test_company_admin_search_is_tenant_scoped(client, auth, make_org, make_user):
    _seed(make_org, make_user)
    rows = client.get(f"{API}/users", headers=auth("admin@alpha.example.com"), params={"q": "victor"})
    assert _emails(rows) == ["victor@alpha.example.com"]


def test_unlock_rules(client, auth, login, make_org, make_user, super_admin):
    a, b, users = _seed(make_org, make_user)
    for _ in range(5):
        login("victor@alpha.example.com", "wrong-Password-1!")
    assert login("victor@alpha.example.com").status_code == 401
    target = users["a_view"]
    assert client.post(f"{API}/users/{target.id}/unlock", headers=auth("victor@bravo.example.com")).status_code == 403
    assert client.post(f"{API}/users/{target.id}/unlock", headers=auth("admin@bravo.example.com")).status_code == 404  # other tenant
    assert client.post(f"{API}/users/{users['a_admin'].id}/unlock", headers=auth("admin@alpha.example.com")).status_code == 403  # self
    assert client.post(f"{API}/users/{target.id}/unlock", headers=auth("admin@alpha.example.com")).status_code == 200
    assert login("victor@alpha.example.com").status_code == 200


def test_revoke_sessions_and_session_listing(client, auth, make_org, make_user):
    _, _, users = _seed(make_org, make_user)
    victim_h = auth("victor@alpha.example.com")
    auth("victor@alpha.example.com")  # a second device
    admin = auth("admin@alpha.example.com")
    sessions = client.get(f"{API}/users/{users['a_view'].id}/sessions", headers=admin).json()
    assert len(sessions) == 2 and all("ip" in s and "device" in s for s in sessions)
    assert client.get(f"{API}/auth/me", headers=victim_h).status_code == 200
    r = client.post(f"{API}/users/{users['a_view'].id}/revoke-sessions", headers=admin)
    assert r.json() == {"revoked": 2}
    assert client.get(f"{API}/auth/me", headers=victim_h).status_code == 401
    assert client.get(f"{API}/users/{users['a_view'].id}/sessions", headers=admin).json() == []


def test_revoke_and_session_views_are_tenant_scoped_and_level_guarded(client, auth, make_org, make_user):
    _, _, users = _seed(make_org, make_user)
    admin = auth("admin@alpha.example.com")
    assert client.post(f"{API}/users/{users['b_view'].id}/revoke-sessions", headers=admin).status_code == 404
    assert client.get(f"{API}/users/{users['b_view'].id}/sessions", headers=admin).status_code == 404
    mgr = auth("maria@alpha.example.com")
    assert client.post(f"{API}/users/{users['a_view'].id}/revoke-sessions", headers=mgr).status_code == 403


def test_audit_filters(client, auth, login, super_admin, make_org, make_user):
    _, _, users = _seed(make_org, make_user)
    login("victor@alpha.example.com", "wrong-Password-1!")
    login("victor@alpha.example.com")
    h = auth(ROOT)
    failures = client.get(f"{API}/audit", headers=h, params={"outcome": "failure"}).json()
    assert failures and all(r["outcome"] == "failure" for r in failures)
    mine = client.get(f"{API}/audit", headers=h, params={"actor_id": str(users["a_view"].id)}).json()
    assert {r["action"] for r in mine} == {"login.failed", "login.success"}
    future = (utcnow() + timedelta(days=1)).isoformat()
    assert client.get(f"{API}/audit", headers=h, params={"since": future}).json() == []
    past = (utcnow() - timedelta(days=1)).isoformat()
    assert client.get(f"{API}/audit", headers=h, params={"since": past}).json() != []
    # A tenant admin's filters cannot escape their own company.
    alpha = client.get(f"{API}/audit", headers=auth("admin@alpha.example.com"),
                       params={"actor_id": str(users["b_view"].id)}).json()
    assert alpha == []


def test_user_records_expose_lock_state(client, auth, super_admin, make_org, make_user, db):
    _, _, users = _seed(make_org, make_user)
    users["a_view"].locked_until = utcnow() + timedelta(minutes=10)
    db.commit()
    rows = {r["email"]: r for r in client.get(f"{API}/users", headers=auth(ROOT)).json()}
    assert rows["victor@alpha.example.com"]["locked"] is True and rows["victor@bravo.example.com"]["locked"] is False


def test_meta_roles_matrix_for_any_authenticated_user(client, auth, make_org, make_user):
    assert client.get(f"{API}/meta/roles").status_code == 401
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    body = client.get(f"{API}/meta/roles", headers=auth("v@acme.example.com")).json()
    assert [r["name"] for r in body["roles"]][0] == "super_admin" and [r["name"] for r in body["roles"]][-1] == "viewer"
    viewer = next(r for r in body["roles"] if r["name"] == "viewer")
    assert set(viewer["permissions"]) == {"asset.view", "vulnerability.view", "report.download"}
    assert next(p for p in body["permissions"] if p["code"] == "company.create")["platform_only"] is True
