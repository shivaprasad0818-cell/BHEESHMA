"""Engine, session factory and tenant context for PostgreSQL row-level security."""
from __future__ import annotations

import uuid
from collections.abc import Iterator

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import Session as OrmSession
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool, StaticPool

from app.core.config import get_settings

_url = get_settings().database_url
_kwargs: dict = {}
if _url.startswith("sqlite"):
    _kwargs["connect_args"] = {"check_same_thread": False}
    if _url in ("sqlite://", "sqlite:///:memory:"):
        _kwargs["poolclass"] = StaticPool

if get_settings().db_serverless and not _url.startswith("sqlite"):
    # Serverless functions (e.g. Vercel) + a pooled endpoint (PgBouncer, transaction mode): no client-side pool and no server-side
    # prepared statements. Tenant context uses transaction-local set_config, which is safe with transaction pooling.
    _kwargs["poolclass"] = NullPool
    _kwargs["connect_args"] = {"prepare_threshold": None}
engine = create_engine(_url, pool_pre_ping=True, **_kwargs)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def _apply_tenant(connection, org_id: str, is_platform: bool) -> None:
    if connection.dialect.name == "postgresql":
        connection.execute(
            text("SELECT set_config('app.current_org', :o, true), set_config('app.is_platform', :p, true)"),
            {"o": org_id, "p": "on" if is_platform else "off"},
        )


@event.listens_for(OrmSession, "after_begin")
def _on_begin(session: OrmSession, transaction, connection) -> None:
    org_id, is_platform = session.info.get("tenant", ("", False))
    _apply_tenant(connection, org_id, is_platform)


def set_tenant_context(db: OrmSession, org_id: uuid.UUID | None, is_platform: bool) -> None:
    """Bind this session to a tenant. Applies to the current and later transactions.
    With no context set, RLS-protected tables return no rows (deny by default)."""
    value = (str(org_id) if org_id else "", is_platform)
    db.info["tenant"] = value
    if db.in_transaction():
        _apply_tenant(db.connection(), *value)


def get_db() -> Iterator[OrmSession]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
