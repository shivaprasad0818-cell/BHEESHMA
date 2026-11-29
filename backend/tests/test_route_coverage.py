"""Deny-by-default regression test: a new endpoint cannot ship without authentication or a declared permission unless it is
deliberately added to the public allowlist below."""
from app.api.introspect import routes
from app.main import app

API = "/api/v1"
PUBLIC = {
    ("GET", f"{API}/health"),
    ("POST", f"{API}/auth/login"), ("POST", f"{API}/auth/refresh"), ("POST", f"{API}/auth/register"),
    ("POST", f"{API}/auth/forgot-password"), ("POST", f"{API}/auth/reset-password"), ("POST", f"{API}/auth/verify-email"),
}


def test_every_non_public_route_requires_authentication():
    open_routes = {(r["method"], r["path"]) for r in routes(app) if not r["authenticated"]}
    assert open_routes - PUBLIC == set(), f"Unauthenticated routes not on the allowlist: {sorted(open_routes - PUBLIC)}"
    assert PUBLIC - open_routes == set(), f"Allowlist entries that no longer exist or became protected: {sorted(PUBLIC - open_routes)}"


def test_mutating_routes_declare_a_permission_or_are_self_service():
    SELF_SERVICE_PREFIXES = (f"{API}/auth/", f"{API}/me")      # act only on the caller's own account
    unguarded = [(r["method"], r["path"]) for r in routes(app)
                 if r["method"] in ("POST", "PUT", "PATCH", "DELETE") and r["authenticated"] and not (r["all_of"] or r["any_of"])
                 and not r["path"].startswith(SELF_SERVICE_PREFIXES) and (r["method"], r["path"]) not in PUBLIC]
    assert unguarded == [], f"State-changing routes with no declared permission: {unguarded}"


def test_introspection_sees_permissions():
    by = {(r["method"], r["path"]): r for r in routes(app)}
    assert by[("POST", f"{API}/reports")]["all_of"] == ["report.generate"]
    assert set(by[("POST", f"{API}/reports/{{rid}}/submit")]["any_of"]) == {"report.submit", "report.generate"}
