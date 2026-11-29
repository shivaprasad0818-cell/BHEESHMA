"""Split hosting: frontend on another origin (cookie SameSite/CORS) and a scan worker that is not on the API host."""
import pytest
from sqlalchemy import select

from app.core import config
from app.scanning import registry
from app.workers import heartbeat

API = "/api/v1"


def settings(monkeypatch, **over):
    base = config.get_settings()
    import dataclasses
    new = dataclasses.replace(base, **over)
    for mod in ("app.auth.router", "app.scanning.registry", "app.scans.router"):
        monkeypatch.setattr(f"{mod}.get_settings", lambda n=new: n)
    return new


def test_cookie_none_requires_secure(monkeypatch):
    monkeypatch.setenv("COOKIE_SAMESITE", "none"); monkeypatch.setenv("COOKIE_SECURE", "false")
    config.get_settings.cache_clear()
    with pytest.raises(config.ConfigurationError):
        config.get_settings()
    monkeypatch.delenv("COOKIE_SAMESITE"); monkeypatch.delenv("COOKIE_SECURE")
    config.get_settings.cache_clear()


def test_cross_site_cookie_attributes_and_origin_check(client, db, make_org, make_user, monkeypatch):
    org = make_org("Acme"); make_user(org, "viewer", "v@acme.example.com")
    settings(monkeypatch, cookie_samesite="none", cookie_secure=True, cors_origins=("https://me.github.io",))
    body = {"email": "v@acme.example.com", "password": "Str0ng!Passphrase#1"}
    r = client.post(f"{API}/auth/login", json=body, headers={"origin": "https://me.github.io"})
    assert r.status_code == 200
    c = r.headers["set-cookie"].lower()
    assert "samesite=none" in c and "secure" in c and "httponly" in c
    cookie = {"cookie": r.headers["set-cookie"].split(";")[0]}
    assert client.post(f"{API}/auth/refresh", headers={**cookie, "origin": "https://evil.example"}).status_code == 403
    assert client.post(f"{API}/auth/refresh", headers=cookie).status_code == 403               # no Origin at all with SameSite=None
    assert client.post(f"{API}/auth/refresh", headers={**cookie, "origin": "https://me.github.io"}).status_code == 200


def test_cors_preflight_for_frontend_origin(monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import create_app
    settings_obj = config.get_settings()
    import dataclasses
    new = dataclasses.replace(settings_obj, cors_origins=("https://me.github.io",))
    monkeypatch.setattr("app.main.get_settings", lambda: new)
    c = TestClient(create_app())
    r = c.options(f"{API}/auth/login", headers={"origin": "https://me.github.io", "access-control-request-method": "POST", "access-control-request-headers": "authorization,content-type"})
    assert r.status_code == 200 and r.headers["access-control-allow-origin"] == "https://me.github.io" and r.headers["access-control-allow-credentials"] == "true"
    r = c.options(f"{API}/auth/login", headers={"origin": "https://evil.example", "access-control-request-method": "POST"})
    assert "access-control-allow-origin" not in r.headers


def test_remote_worker_capabilities(db, monkeypatch):
    settings(monkeypatch, scan_worker_mode="remote")
    monkeypatch.setattr(heartbeat, "read_caps", lambda client=None: None)
    caps = registry.capabilities(db)
    assert caps["port_scan"]["available"] is False and "No scan worker" in caps["port_scan"]["reason"]
    published = {"port_scan": {"available": True, "reason": None, "tool": "nmap", "module": "network"},
                 "static_analysis": {"available": True, "reason": None, "tool": "bandit", "module": "source"}}
    monkeypatch.setattr(heartbeat, "read_caps", lambda client=None: dict(published))
    assert registry.capabilities(db)["port_scan"]["available"] is True


def test_uploads_disabled_is_reported_and_enforced(client, db, make_org, make_user, auth, monkeypatch):
    org = make_org("Acme"); make_user(org, "penetration_tester", "t@acme.example.com")
    h = auth("t@acme.example.com")
    settings(monkeypatch, uploads_enabled=False)
    r = client.post(f"{API}/scans/uploads", headers=h, files={"file": ("a.zip", b"PK\x05\x06" + b"\0" * 18)})
    assert r.status_code == 503 and "disabled" in r.json()["detail"]
