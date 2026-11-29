"""Reads the FastAPI route table to report which permission(s) guard each endpoint. Used by the docs generator and by the
route-coverage test that enforces deny-by-default."""
from __future__ import annotations

from fastapi.routing import APIRoute

from app.authz import deps


def _walk(dependant):
    for d in dependant.dependencies:
        yield d
        yield from _walk(d)


def guard(route: APIRoute) -> dict:
    """{'authenticated': bool, 'all_of': [...], 'any_of': [...]}"""
    out = {"authenticated": False, "all_of": [], "any_of": []}
    for d in _walk(route.dependant):
        call = d.call
        if call is deps.get_principal:
            out["authenticated"] = True
        elif getattr(call, "__qualname__", "").startswith(("require.", "require_any.")) and call.__closure__:
            needed = next((c.cell_contents for c in call.__closure__ if isinstance(c.cell_contents, tuple)), ())
            out["authenticated"] = True
            out["any_of" if call.__qualname__.startswith("require_any") else "all_of"] += list(needed)
    return out


def routes(app=None) -> list[dict]:
    """Every endpoint registered through app.main.ROUTERS, plus /health. (`app` is accepted for symmetry; routers are read directly
    because newer FastAPI versions nest included routers.)"""
    from app.main import API, ROUTERS
    rows = [{"method": "GET", "path": f"{API}/health", "tags": [], "summary": "health", "authenticated": False, "all_of": [], "any_of": []}]
    for router in ROUTERS:
        for r in router.routes:
            if isinstance(r, APIRoute):
                for m in sorted(r.methods - {"HEAD", "OPTIONS"}):
                    rows.append({"method": m, "path": API + r.path, "tags": r.tags, "summary": r.summary or r.name.replace("_", " "), **guard(r)})
    return sorted(rows, key=lambda x: (x["path"], x["method"]))
