import re

import pyotp
from sqlalchemy import select

from app.models.models import Organization, OrgStatus, User
from tests.conftest import PASSWORD

API = "/api/v1"


def _token_from(outbox, index=-1):
    return re.search(r"token=([\w\-.]+)", outbox[index][2]).group(1)


def test_registration_reports_missing_email_config(client):
    # No SMTP configured and no monkeypatch: must say so, not pretend.
    r = client.post(f"{API}/auth/register", json={
        "company_name": "Acme", "full_name": "Ann Admin", "email": "ann@acme.example.com", "password": PASSWORD})
    assert r.status_code == 503 and r.json()["code"] == "not_configured"


def test_register_verify_then_blocked_until_company_approved(client, outbox, login, db):
    r = client.post(f"{API}/auth/register", json={
        "company_name": "Acme", "full_name": "Ann Admin", "email": "ann@acme.example.com", "password": PASSWORD})
    assert r.status_code == 201
    assert login("ann@acme.example.com").status_code == 403  # email not verified
    assert client.post(f"{API}/auth/verify-email", json={"token": _token_from(outbox)}).status_code == 200
    r = login("ann@acme.example.com")
    assert r.status_code == 403 and "pending" in r.json()["detail"]  # company not approved
    org = db.scalar(select(Organization).where(Organization.name == "Acme"))
    org.status = OrgStatus.active
    db.commit()
    r = login("ann@acme.example.com")
    assert r.status_code == 200
    assert r.json()["user"]["role"] == "company_admin" and r.json()["user"]["dashboard"] == "/company"


def test_weak_password_rejected(client, outbox):
    r = client.post(f"{API}/auth/register", json={
        "company_name": "Acme", "full_name": "Ann Admin", "email": "ann@acme.example.com", "password": "short"})
    assert r.status_code == 422


def test_login_success_sets_httponly_refresh_cookie(login, make_org, make_user):
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    r = login("v@acme.example.com")
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert "refresh" not in r.json()  # refresh token never in the body


def test_login_errors_are_generic(login, make_org, make_user):
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    bad_pw = login("v@acme.example.com", "wrong-Password-1!")
    unknown = login("nobody@acme.example.com")
    assert bad_pw.status_code == unknown.status_code == 401
    assert bad_pw.json() == unknown.json()


def test_account_lockout_even_with_correct_password(login, make_org, make_user):
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    for _ in range(5):
        assert login("v@acme.example.com", "wrong-Password-1!").status_code == 401
    locked = login("v@acme.example.com")  # correct password, still refused
    assert locked.status_code == 401


def test_deactivated_user_and_suspended_org_blocked(login, make_org, make_user, db):
    org = make_org("Acme")
    u = make_user(org, "viewer", "v@acme.example.com")
    u.is_active = False
    db.commit()
    assert login("v@acme.example.com").status_code == 403
    u.is_active = True
    org.status = OrgStatus.suspended
    db.commit()
    assert login("v@acme.example.com").status_code == 403


def test_protected_routes_require_authentication(client):
    for path in ("/auth/me", "/users", "/audit", "/auth/sessions"):
        assert client.get(f"{API}{path}").status_code == 401
    bad = {"Authorization": "Bearer not.a.jwt"}
    assert client.get(f"{API}/auth/me", headers=bad).status_code == 401


def test_refresh_rotation_and_reuse_detection(client, login, make_org, make_user):
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    login("v@acme.example.com")
    old_cookie = client.cookies.get("bheeshma_refresh")
    r = client.post(f"{API}/auth/refresh")
    assert r.status_code == 200 and "access_token" in r.json()
    new_cookie = client.cookies.get("bheeshma_refresh")
    assert new_cookie != old_cookie
    # Replaying the already-rotated token is treated as theft...
    client.cookies.set("bheeshma_refresh", old_cookie, path="/api/v1/auth")
    assert client.post(f"{API}/auth/refresh").status_code == 401
    # ...and the whole family is dead, including the legitimately rotated token.
    client.cookies.set("bheeshma_refresh", new_cookie, path="/api/v1/auth")
    assert client.post(f"{API}/auth/refresh").status_code == 401


def test_logout_invalidates_access_token(client, login, make_org, make_user):
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    h = {"Authorization": f"Bearer {login('v@acme.example.com').json()['access_token']}"}
    assert client.get(f"{API}/auth/me", headers=h).status_code == 200
    assert client.post(f"{API}/auth/logout", headers=h).status_code == 200
    assert client.get(f"{API}/auth/me", headers=h).status_code == 401


def test_sessions_listed_and_only_own_revocable(client, login, auth, make_org, make_user):
    org = make_org("Acme")
    make_user(org, "viewer", "a@acme.example.com")
    make_user(org, "viewer", "b@acme.example.com")
    ha = auth("a@acme.example.com")
    sessions = client.get(f"{API}/auth/sessions", headers=ha).json()
    assert len(sessions) == 1 and sessions[0]["current"] is True
    hb = auth("b@acme.example.com")
    sid = client.get(f"{API}/auth/sessions", headers=hb).json()[0]["id"]
    assert client.delete(f"{API}/auth/sessions/{sid}", headers=ha).status_code == 404
    assert client.delete(f"{API}/auth/sessions/{sid}", headers=hb).status_code == 200


def test_password_reset_flow_is_single_use_and_revokes_sessions(client, outbox, login, auth, make_org, make_user):
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    h = auth("v@acme.example.com")
    r = client.post(f"{API}/auth/forgot-password", json={"email": "v@acme.example.com"})
    unknown = client.post(f"{API}/auth/forgot-password", json={"email": "ghost@acme.example.com"})
    assert r.status_code == unknown.status_code == 202 and r.json() == unknown.json()
    assert len(outbox) == 1  # nothing sent for the unknown address
    token = _token_from(outbox)
    new_pw = "An0ther!Strong#Pass"
    assert client.post(f"{API}/auth/reset-password", json={"token": token, "new_password": "weak"}).status_code == 422
    assert client.post(f"{API}/auth/reset-password", json={"token": token, "new_password": new_pw}).status_code == 200
    assert client.post(f"{API}/auth/reset-password", json={"token": token, "new_password": new_pw + "x"}).status_code == 400
    assert client.get(f"{API}/auth/me", headers=h).status_code == 401  # old session revoked
    assert login("v@acme.example.com", PASSWORD).status_code == 401
    assert login("v@acme.example.com", new_pw).status_code == 200


def test_mfa_setup_enforced_at_login(client, login, auth, make_org, make_user, db):
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    h = auth("v@acme.example.com")
    secret = client.post(f"{API}/auth/mfa/setup", headers=h).json()["secret"]
    assert client.post(f"{API}/auth/mfa/enable", headers=h, json={"code": "000000"}).status_code == 400
    assert client.post(f"{API}/auth/mfa/enable", headers=h, json={"code": pyotp.TOTP(secret).now()}).status_code == 200
    stored = db.scalar(select(User).where(User.email == "v@acme.example.com")).mfa_secret_enc
    assert secret not in stored  # encrypted at rest
    r = login("v@acme.example.com")
    assert r.status_code == 401 and r.json()["detail"] == "mfa_required"
    assert login("v@acme.example.com", totp_code="000000").status_code == 401
    assert login("v@acme.example.com", totp_code=pyotp.TOTP(secret).now()).status_code == 200
