"""Environment-driven settings. Nothing secret has a default: missing required
values raise ConfigurationError with an actionable message."""
from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache


class ConfigurationError(RuntimeError):
    """A required setting or integration is not configured."""


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigurationError(
            f"Missing required environment variable {name}. Copy .env.example to .env and set it."
        )
    return value


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    return default if raw is None else raw.strip().lower() in {"1", "true", "yes", "on"}


def _choice(name: str, default: str, allowed: tuple[str, ...]) -> str:
    v = os.environ.get(name, default).strip().lower()
    if v not in allowed:
        raise ConfigurationError(f"{name} must be one of: {', '.join(allowed)}.")
    return v


def _samesite() -> str:
    v = _choice("COOKIE_SAMESITE", "strict", ("strict", "lax", "none"))
    if v == "none" and not _bool("COOKIE_SECURE", True):
        raise ConfigurationError("COOKIE_SAMESITE=none requires COOKIE_SECURE=true (browsers reject it otherwise).")
    return v


@dataclass(frozen=True)
class Settings:
    database_url: str
    jwt_secret: str
    field_encryption_key: str
    access_ttl_minutes: int
    refresh_ttl_days: int
    max_failed_logins: int
    lockout_minutes: int
    cookie_secure: bool
    cookie_samesite: str
    db_serverless: bool
    report_storage: str
    uploads_enabled: bool
    scan_worker_mode: str
    require_email_verification: bool
    app_base_url: str
    cors_origins: tuple[str, ...]
    smtp_host: str
    smtp_port: int
    smtp_user: str
    smtp_password: str
    smtp_from: str


@lru_cache
def get_settings() -> Settings:
    jwt_secret = _required("JWT_SECRET")
    if len(jwt_secret) < 32:
        raise ConfigurationError("JWT_SECRET must be at least 32 characters.")
    return Settings(
        database_url=_required("DATABASE_URL"),
        jwt_secret=jwt_secret,
        field_encryption_key=_required("FIELD_ENCRYPTION_KEY"),
        access_ttl_minutes=int(os.environ.get("ACCESS_TOKEN_TTL_MINUTES", "15")),
        refresh_ttl_days=int(os.environ.get("REFRESH_TOKEN_TTL_DAYS", "7")),
        max_failed_logins=int(os.environ.get("MAX_FAILED_LOGINS", "5")),
        lockout_minutes=int(os.environ.get("LOCKOUT_MINUTES", "15")),
        cookie_secure=_bool("COOKIE_SECURE", True),
        cookie_samesite=_samesite(),
        db_serverless=_bool("DB_SERVERLESS", False),
        report_storage=_choice("REPORT_STORAGE", "file", ("file", "db")),
        uploads_enabled=_bool("UPLOADS_ENABLED", True),
        scan_worker_mode=_choice("SCAN_WORKER_MODE", "local", ("local", "remote")),
        require_email_verification=_bool("REQUIRE_EMAIL_VERIFICATION", True),
        app_base_url=os.environ.get("APP_BASE_URL", "http://localhost:5173").rstrip("/"),
        cors_origins=tuple(o for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()),
        smtp_host=os.environ.get("SMTP_HOST", "").strip(),
        smtp_port=int(os.environ.get("SMTP_PORT", "587")),
        smtp_user=os.environ.get("SMTP_USER", "").strip(),
        smtp_password=os.environ.get("SMTP_PASSWORD", ""),
        smtp_from=os.environ.get("SMTP_FROM", "").strip(),
    )
