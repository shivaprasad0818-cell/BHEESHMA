from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.audit.anchor import full_check
from app.authz.deps import Principal, require
from app.db.session import get_db
from app.models.models import AuditLog

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("")
def list_audit(
    organization_id: uuid.UUID | None = None, action: str | None = None,
    actor_id: uuid.UUID | None = None, outcome: str | None = None,
    resource_type: str | None = None, since: datetime | None = None, until: datetime | None = None,
    limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
    p: Principal = Depends(require("audit.view")), db: DbSession = Depends(get_db),
):
    q = select(AuditLog).order_by(AuditLog.id.desc())
    if p.is_platform:
        if organization_id:
            q = q.where(AuditLog.organization_id == organization_id)
    else:
        q = q.where(AuditLog.organization_id == p.org_id)  # tenants see only their own trail
    if action:
        q = q.where(AuditLog.action == action)
    if actor_id:
        q = q.where(AuditLog.actor_id == actor_id)
    if outcome:
        q = q.where(AuditLog.outcome == outcome)
    if resource_type:
        q = q.where(AuditLog.resource_type == resource_type)
    if since:
        q = q.where(AuditLog.created_at >= since)
    if until:
        q = q.where(AuditLog.created_at <= until)
    return [
        {"id": r.id, "at": r.created_at, "organization_id": str(r.organization_id) if r.organization_id else None,
         "actor_id": str(r.actor_id) if r.actor_id else None, "action": r.action,
         "resource_type": r.resource_type, "resource_id": r.resource_id, "outcome": r.outcome,
         "ip": r.ip_address, "detail": r.detail}
        for r in db.scalars(q.limit(limit).offset(offset))
    ]


@router.get("/verify")
def verify(p: Principal = Depends(require("audit.view")), db: DbSession = Depends(get_db)):
    if not p.is_platform:
        raise HTTPException(403, "Only platform administrators can verify the global chain")
    return full_check(db)           # {"intact", "first_invalid_id", "anchor_problems", "ok"}
