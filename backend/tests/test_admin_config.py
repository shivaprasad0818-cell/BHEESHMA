import json

import pytest
from sqlalchemy import select

from app.core import ratelimit
from app.core.runtime_config import get_secret
from app.config_admin import status as checks
from app.models.models import AuditLog, SystemSetting
from tests.conftest import PASSWORD

API = "/api/v1"
ROOT = "root@bheeshma.example.com"


def test_all_categories_listed_and_secrets_masked(client, auth, super_admin):
    cfg = client.get(f"{API}/config", headers=auth(ROOT)).json()
    assert set(cfg) == {"security", "api", "scanner", "ai", "plans"}
    assert cfg["scanner"]["zap_api_key_configured"] is False and "zap_api_key" not in cfg["scanner"]
    assert cfg["ai"]["api_key_configured"] is False and "api_key" not in cfg["ai"]


@pytest.mark.parametrize("role", ["company_admin", "security_manager", "viewer"])
def test_tenant_users_cannot_read_or_change_platform_config(client, auth, make_org, make_user, role):
    make_user(make_org("Acme"), role, "u@acme.example.com")
    h = auth("u@acme.example.com")
    assert client.get(f"{API}/config", headers=h).status_code == 403
    assert client.put(f"{API}/config/scanner", headers=h, json={}).status_code == 403
    assert client.get(f"{API}/config/database", headers=h).status_code == 403
    assert client.get(f"{API}/config/scanners/status", headers=h).status_code == 403


def test_unauthenticated_config_access_denied(client):
    assert client.get(f"{API}/config").status_code == 401


def test_secret_lifecycle_never_leaks_and_is_encrypted_at_rest(client, auth, super_admin, db):
    h = auth(ROOT)
    key = "zap-super-secret-key-123"
    r = client.put(f"{API}/config/scanner", headers=h, json={"zap_url": "http://zap:8080/", "zap_api_key": key})
    assert r.status_code == 200 and r.json()["zap_api_key_configured"] is True
    assert key not in r.text and r.json()["zap_url"] == "http://zap:8080"
    assert key not in client.get(f"{API}/config", headers=h).text
    stored = db.get(SystemSetting, "scanner").value["zap_api_key"]
    assert key not in json.dumps(stored) and get_secret(db, "scanner", "zap_api_key") == key
    # Omitting the secret keeps it; echoing the *_configured flag is tolerated.
    r = client.put(f"{API}/config/scanner", headers=h, json={"zap_url": "http://zap:8080", "zap_api_key_configured": True})
    assert r.json()["zap_api_key_configured"] is True
    # Empty string clears it.
    r = client.put(f"{API}/config/scanner", headers=h, json={"zap_api_key": ""})
    assert r.json()["zap_api_key_configured"] is False


def test_config_changes_audited_by_field_name_only(client, auth, super_admin, db):
    h = auth(ROOT)
    client.put(f"{API}/config/ai", headers=h, json={"enabled": True, "model": "some-model", "api_key": "AIza-topsecret"})
    row = db.scalar(select(AuditLog).where(AuditLog.action == "config.changed"))
    assert row.actor_id == super_admin.id and row.resource_id == "ai"
    assert set(row.detail["fields"]) == {"enabled", "model", "api_key"}
    assert "topsecret" not in json.dumps(row.detail)


@pytest.mark.parametrize("category,body", [
    ("scanner", {"default_timeout_seconds": 5000, "max_timeout_seconds": 100}),
    ("scanner", {"zap_url": "javascript:alert(1)"}),
    ("scanner", {"semgrep_rules": "rules; rm -rf /"}),
    ("scanner", {"unknown_field": 1}),
    ("ai", {"enabled": True, "model": ""}),
    ("ai", {"provider": "other"}),
    ("security", {"password_min_length": 4}),
    ("security", {"max_failed_logins": 1}),
    ("api", {"login_attempts_per_ip_per_minute": 100000}),
    ("plans", {"plans": {"Bad Name": {"max_assets": 1, "max_scans_per_month": 1, "max_users": 1}}}),
    ("plans", {"plans": {"gold": {"max_assets": -1, "max_scans_per_month": 1, "max_users": 1}}}),
])
def test_invalid_settings_rejected(client, auth, super_admin, category, body):
    assert client.put(f"{API}/config/{category}", headers=auth(ROOT), json=body).status_code == 422


def test_unknown_category_404(client, auth, super_admin):
    assert client.get(f"{API}/config/nope", headers=auth(ROOT)).status_code == 404
    assert client.put(f"{API}/config/nope", headers=auth(ROOT), json={}).status_code == 404


# ---- settings that something actually reads ------------------------------------------------
def test_lockout_threshold_follows_security_config(client, auth, login, super_admin, make_org, make_user):
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    client.put(f"{API}/config/security", headers=auth(ROOT), json={"max_failed_logins": 3})
    for _ in range(3):
        login("v@acme.example.com", "wrong-Password-1!")
    assert login("v@acme.example.com").status_code == 401  # locked after 3, correct password refused


def test_password_min_length_follows_security_config(client, auth, super_admin, outbox):
    client.put(f"{API}/config/security", headers=auth(ROOT), json={"password_min_length": 20})
    r = client.post(f"{API}/auth/register", json={
        "company_name": "Acme", "full_name": "Ann Admin", "email": "ann@acme.example.com", "password": PASSWORD})
    assert r.status_code == 422 and "20 characters" in r.json()["detail"]


def test_custom_plan_usable_for_new_companies(client, auth, super_admin, outbox):
    h = auth(ROOT)
    body = {"plans": {"gold": {"max_assets": 77, "max_scans_per_month": 88, "max_users": 9}}}
    assert client.put(f"{API}/config/plans", headers=h, json=body).status_code == 200
    r = client.post(f"{API}/companies", headers=h, json={
        "name": "Globex", "contact_email": "it@globex.example.com", "plan": "gold",
        "admin_email": "boss@globex.example.com", "admin_full_name": "Gloria Boss"})
    assert r.status_code == 201 and r.json()["subscription"]["max_assets"] == 77


def test_login_rate_limit_per_ip(client, auth, login, super_admin, make_org, make_user, db):
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    client.put(f"{API}/config/api", headers=auth(ROOT), json={"login_attempts_per_ip_per_minute": 3})
    ratelimit.reset()
    codes = [login("v@acme.example.com", "wrong-Password-1!").status_code for _ in range(5)]
    assert codes[:3] == [401, 401, 401] and codes[3:] == [429, 429]
    r = login("v@acme.example.com")  # even the right password is throttled
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
    assert len(db.scalars(select(AuditLog).where(AuditLog.action == "ratelimit.exceeded")).all()) == 1


# ---- live status checks -----------------------------------------------------------------------
def test_scanner_status_reports_what_it_finds(client, auth, super_admin, monkeypatch):
    h = auth(ROOT)
    monkeypatch.setattr(checks.shutil, "which", lambda b: "/usr/bin/nmap" if b == "nmap" else None)
    st = client.get(f"{API}/config/scanners/status", headers=h).json()
    assert st["nmap"] == {"enabled": True, "installed": True, "path": "/usr/bin/nmap", "ready": True}
    assert st["sslyze"]["installed"] is False and st["sslyze"]["ready"] is False
    assert st["zap"]["configured"] is False and st["zap"]["ready"] is False and "ZAP URL" in st["zap"]["message"]
    client.put(f"{API}/config/scanner", headers=h, json={"zap_url": "http://zap:8080", "zap_api_key": "k"})
    seen = {}
    monkeypatch.setattr(checks, "check_zap", lambda url, key: seen.update(url=url, key=key) or {"reachable": True, "version": "2.15"})
    st = client.get(f"{API}/config/scanners/status", headers=h).json()
    assert st["zap"]["ready"] is True and st["zap"]["version"] == "2.15" and seen == {"url": "http://zap:8080", "key": "k"}
    monkeypatch.setattr(checks, "check_zap", lambda url, key: {"reachable": False, "error": "ConnectError"})
    assert client.get(f"{API}/config/scanners/status", headers=h).json()["zap"]["ready"] is False


def test_ai_status_messages_are_honest(client, auth, super_admin):
    h = auth(ROOT)
    assert client.get(f"{API}/config/ai/status", headers=h).json()["ready"] is False
    client.put(f"{API}/config/ai", headers=h, json={"enabled": True, "model": "m"})
    st = client.get(f"{API}/config/ai/status", headers=h).json()
    assert st["ready"] is False and "no API key" in st["message"]
    client.put(f"{API}/config/ai", headers=h, json={"enabled": True, "model": "m", "api_key": "k"})
    assert client.get(f"{API}/config/ai/status", headers=h).json()["ready"] is True


def test_database_status_read_only_and_credentials_hidden(client, auth, super_admin):
    r = client.get(f"{API}/config/database", headers=auth(ROOT))
    body = r.json()
    assert body["reachable"] is True and body["editable"] is False and body["tables"] == 19
    assert "password" not in r.text.lower().replace("no password", "")
