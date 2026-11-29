"""Hash-chained, append-only audit logging.

row_hash = SHA256(prev_hash || canonical_json(row)). Editing or deleting any
row breaks verification from that point on."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import uuid

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.security import as_utc, utcnow
from app.models.models import AuditLog

GENESIS = "0" * 64


def _canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def _payload(row: AuditLog) -> dict:
    return {
        "organization_id": str(row.organization_id) if row.organization_id else None,
        "actor_id": str(row.actor_id) if row.actor_id else None,
        "action": row.action,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "outcome": row.outcome,
        "ip_address": row.ip_address,
        "detail": row.detail,
        "ts": int(as_utc(row.created_at).timestamp() * 1_000_000),
    }


def _digest(prev_hash: str, payload: dict) -> str:
    return hashlib.sha256((prev_hash + _canonical(payload)).encode()).hexdigest()


def record(
    db: Session,
    action: str,
    *,
    actor_id: uuid.UUID | None = None,
    organization_id: uuid.UUID | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    outcome: str = "success",
    ip: str | None = None,
    detail: dict | None = None,
) -> AuditLog:
    """Append an audit row inside the caller's transaction (caller commits)."""
    if ip is not None:
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:                       # never let an odd client address break (or fail) an audited action
            detail = {**(detail or {}), "client_address_unparsed": str(ip)[:60]}
            ip = None
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(727274)"))  # serialise the chain
    prev = db.scalar(select(AuditLog.row_hash).order_by(AuditLog.id.desc()).limit(1)) or GENESIS
    row = AuditLog(
        organization_id=organization_id, actor_id=actor_id, action=action,
        resource_type=resource_type, resource_id=resource_id, outcome=outcome,
        ip_address=ip, detail=detail or {}, prev_hash=prev, row_hash="",
        created_at=utcnow(),
    )
    row.row_hash = _digest(prev, _payload(row))
    db.add(row)
    db.flush()
    return row


def verify_chain(db: Session) -> tuple[bool, int | None]:
    """Return (intact, first_bad_row_id)."""
    prev = GENESIS
    for row in db.scalars(select(AuditLog).order_by(AuditLog.id)):
        if row.prev_hash != prev or row.row_hash != _digest(prev, _payload(row)):
            return False, row.id
        prev = row.row_hash
    return True, None
