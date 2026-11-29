from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.audit.router import router as audit_router
from app.auth.router import router as auth_router
from app.dashboard.router import router as dashboard_router
from app.assets.router import router as assets_router
from app.scans.router import router as scans_router
from app.vulns.router import router as vulns_router
from app.ai.router import router as ai_router
from app.reports.router import router as reports_router
from app.config_admin.router import meta_router, router as config_router
from app.monitoring.router import router as monitoring_router
from app.companies.router import router as companies_router
from app.core.config import ConfigurationError, get_settings
from app.users.router import router as users_router

API = "/api/v1"

ROUTERS = (auth_router, users_router, audit_router, companies_router, config_router, meta_router, monitoring_router, dashboard_router,
           assets_router, scans_router, vulns_router, ai_router, reports_router)


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(title="BHEESHMA", version="0.2.0", docs_url=f"{API}/docs", openapi_url=f"{API}/openapi.json")
    if s.cors_origins:
        app.add_middleware(
            CORSMiddleware, allow_origins=list(s.cors_origins), allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type"],
        )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith(API):
            resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    @app.exception_handler(ConfigurationError)
    async def not_configured(_: Request, exc: ConfigurationError):
        return JSONResponse(status_code=503, content={"detail": str(exc), "code": "not_configured"})

    @app.get(f"{API}/health")
    def health():
        return {"status": "ok"}

    for r in ROUTERS:
        app.include_router(r, prefix=API)
    return app


app = create_app()
