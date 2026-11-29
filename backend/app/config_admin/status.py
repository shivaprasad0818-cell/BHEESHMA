"""Live checks behind the System Configuration screens. Every check reports what
it actually observed; nothing is assumed to work."""
from __future__ import annotations

import shutil
import time

import httpx
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session as DbSession

from app.core.runtime_config import get_secret, load_config
from app.db.session import engine
from app.models.models import Base

TOOL_BINARIES = {"nmap": "nmap", "sslyze": "sslyze", "bandit": "bandit", "semgrep": "semgrep"}


def check_zap(url: str, api_key: str | None) -> dict:
    try:
        r = httpx.get(f"{url}/JSON/core/view/version/", timeout=5,
                      headers={"X-ZAP-API-Key": api_key} if api_key else {})
    except httpx.HTTPError as exc:
        return {"reachable": False, "error": exc.__class__.__name__}
    if r.status_code != 200:
        return {"reachable": False, "error": f"HTTP {r.status_code}"}
    try:
        return {"reachable": True, "version": r.json().get("version")}
    except ValueError:
        return {"reachable": False, "error": "unexpected response"}


def scanner_status(db: DbSession) -> dict:
    cfg = load_config(db, "scanner")
    out: dict[str, dict] = {}
    for name, binary in TOOL_BINARIES.items():
        enabled = getattr(cfg, f"{name}_enabled")
        path = shutil.which(binary)
        out[name] = {"enabled": enabled, "installed": path is not None, "path": path,
                     "ready": enabled and path is not None}
    zap: dict = {"enabled": cfg.zap_enabled, "configured": bool(cfg.zap_url),
                 "api_key_configured": bool(cfg.zap_api_key)}
    if cfg.zap_enabled and cfg.zap_url:
        zap.update(check_zap(cfg.zap_url, get_secret(db, "scanner", "zap_api_key")))
    else:
        zap["reachable"] = False
        zap["message"] = ("ZAP is disabled" if not cfg.zap_enabled
                          else "Set the ZAP URL to enable web application scanning")
    zap["ready"] = bool(zap.get("reachable")) and cfg.zap_enabled
    out["zap"] = zap
    return out


def ai_status(db: DbSession) -> dict:
    cfg = load_config(db, "ai")
    has_key = bool(cfg.api_key)
    if not cfg.enabled:
        message = "AI analysis is disabled"
    elif not has_key:
        message = "AI is enabled but no API key is configured. Add a Gemini API key."
    else:
        message = "Configured. The key is validated on first use."
    return {"enabled": cfg.enabled, "provider": cfg.provider, "model": cfg.model,
            "api_key_configured": has_key, "ready": cfg.enabled and has_key, "message": message}


def database_status(db: DbSession) -> dict:
    url = make_url(str(engine.url))
    info: dict = {
        "dialect": engine.dialect.name, "host": url.host, "port": url.port, "database": url.database,
        "username": url.username, "editable": False,
        "message": "Database connection settings come from DATABASE_URL and need a restart to change.",
    }
    start = time.perf_counter()
    try:
        db.execute(text("SELECT 1"))
        info.update(reachable=True, latency_ms=round((time.perf_counter() - start) * 1000, 1))
    except Exception as exc:
        return {**info, "reachable": False, "error": exc.__class__.__name__}
    info["tables"] = len(Base.metadata.tables)
    if engine.dialect.name == "postgresql":
        info["server_version"] = db.scalar(text("SHOW server_version"))
        rows = db.execute(text(
            "SELECT relname FROM pg_class WHERE relkind='r' AND relrowsecurity AND relforcerowsecurity")).all()
        info["row_level_security_tables"] = sorted(r[0] for r in rows)
        info["superuser"] = db.scalar(text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user"))
    else:
        info["row_level_security_tables"] = []
        info["note"] = "Row-level security is PostgreSQL-only; this database does not provide it."
    return info
