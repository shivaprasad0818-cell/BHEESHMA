"""Platform settings editable by the Super Admin at runtime.

Environment variables stay the source for infrastructure (database, JWT and
encryption keys, SMTP). This module holds operational settings that can change
without a restart. Only settings that something actually reads are exposed.

Secret fields (API keys) are Fernet-encrypted at rest and never returned: the
API reports only `<field>_configured: true|false`.
"""
from __future__ import annotations

import logging
import re
import uuid
from typing import ClassVar

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from sqlalchemy.orm import Session as DbSession

from app.core.config import get_settings
from app.core.scan_policy import SAFE_SCAN_METHODS
from app.core.security import decrypt_secret, encrypt_secret
from app.models.models import SystemSetting

log = logging.getLogger(__name__)
_URL = re.compile(r"^https?://[^\s/$.?#][^\s]*$", re.IGNORECASE)


class _Config(BaseModel):
    model_config = ConfigDict(extra="forbid")
    SECRETS: ClassVar[tuple[str, ...]] = ()


class SecurityConfig(_Config):
    """Platform-wide security policy."""
    password_min_length: int = Field(default=12, ge=12, le=64)
    max_failed_logins: int = Field(default_factory=lambda: get_settings().max_failed_logins, ge=3, le=20)
    lockout_minutes: int = Field(default_factory=lambda: get_settings().lockout_minutes, ge=1, le=1440)


class ApiConfig(_Config):
    login_attempts_per_ip_per_minute: int = Field(default=20, ge=3, le=1000)


class ScannerConfig(_Config):
    SECRETS: ClassVar[tuple[str, ...]] = ("zap_api_key",)
    max_concurrent_scans: int = Field(default=5, ge=1, le=100)
    default_timeout_seconds: int = Field(default=3600, ge=60, le=86_400)
    max_timeout_seconds: int = Field(default=14_400, ge=60, le=86_400)
    nmap_enabled: bool = True
    zap_enabled: bool = True
    zap_url: str | None = None
    zap_api_key: str | None = None
    sslyze_enabled: bool = True
    bandit_enabled: bool = True
    semgrep_enabled: bool = True
    semgrep_rules: str = Field(default="p/default", pattern=r"^[A-Za-z0-9_./:@-]{1,100}$")

    @field_validator("zap_url")
    @classmethod
    def _url(cls, v):
        if v in (None, ""):
            return None
        if not _URL.match(v):
            raise ValueError("zap_url must be an http(s) URL")
        return v.rstrip("/")

    @model_validator(mode="after")
    def _timeouts(self):
        if self.default_timeout_seconds > self.max_timeout_seconds:
            raise ValueError("default_timeout_seconds cannot exceed max_timeout_seconds")
        return self


class AIConfig(_Config):
    SECRETS: ClassVar[tuple[str, ...]] = ("api_key",)
    enabled: bool = False
    provider: str = Field(default="gemini", pattern=r"^gemini$")
    model: str = Field(default="", max_length=100, pattern=r"^[A-Za-z0-9_.:-]*$")
    api_key: str | None = None
    max_output_tokens: int = Field(default=2048, ge=256, le=8192)
    daily_org_quota: int = Field(default=50, ge=1, le=5000)

    @model_validator(mode="after")
    def _enabled_needs_model(self):
        if self.enabled and not self.model:
            raise ValueError("model is required when AI is enabled")
        return self


class PlanLimits(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_assets: int = Field(ge=0, le=100_000)
    max_scans_per_month: int = Field(ge=0, le=1_000_000)
    max_users: int = Field(ge=1, le=100_000)


class PlansConfig(_Config):
    """Overrides or additions to the built-in subscription plan templates."""
    plans: dict[str, PlanLimits] = Field(default_factory=dict)

    @field_validator("plans")
    @classmethod
    def _names(cls, v):
        for name in v:
            if not re.fullmatch(r"[a-z][a-z0-9_-]{1,30}", name):
                raise ValueError(f"invalid plan name '{name}' (lowercase letters, digits, - or _)")
        return v


CATEGORIES: dict[str, type[_Config]] = {
    "security": SecurityConfig, "api": ApiConfig, "scanner": ScannerConfig,
    "ai": AIConfig, "plans": PlansConfig,
}


def _stored(db: DbSession, category: str) -> dict:
    row = db.get(SystemSetting, category)
    return dict(row.value) if row else {}


def load_config(db: DbSession, category: str):
    """Typed settings with defaults applied. Secret fields hold ciphertext here;
    use get_secret() to read one."""
    model = CATEGORIES[category]
    try:
        return model.model_validate(_stored(db, category))
    except ValidationError:
        log.exception("stored %s settings are invalid; using defaults", category)
        return model()


def get_secret(db: DbSession, category: str, field: str) -> str | None:
    token = getattr(load_config(db, category), field, None)
    return decrypt_secret(token) if token else None


def public_view(category: str, cfg: _Config) -> dict:
    data = cfg.model_dump()
    for field in cfg.SECRETS:
        data[f"{field}_configured"] = bool(data.pop(field))
    return data


def save_config(db: DbSession, category: str, incoming: _Config, actor_id: uuid.UUID) -> list[str]:
    """Replace the category's settings. For secret fields: None keeps the stored
    value, "" clears it, any other string replaces it. Returns changed field names."""
    old = _stored(db, category)
    new = incoming.model_dump()
    changed: list[str] = []
    for field in incoming.SECRETS:
        value = new.get(field)
        if value is None:
            new[field] = old.get(field)
        elif value == "":
            new[field] = None
            if old.get(field):
                changed.append(field)
        else:
            new[field] = encrypt_secret(value)
            changed.append(field)
    defaults = CATEGORIES[category]().model_dump()
    for field, value in new.items():
        if field in incoming.SECRETS:
            continue
        if value != old.get(field, defaults.get(field)):
            changed.append(field)
    row = db.get(SystemSetting, category)
    if row is None:
        db.add(SystemSetting(key=category, value=new, updated_by=actor_id))
    else:
        row.value, row.updated_by = new, actor_id
    db.flush()
    return sorted(set(changed))


def effective_methods() -> tuple[str, ...]:
    return SAFE_SCAN_METHODS
