from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.authz.deps import Principal, require
from app.db.session import get_db
from app.models.models import ScanJob, ScanStatus
from app.monitoring import service as svc
from app.workers import heartbeat

router = APIRouter(prefix="/monitoring", tags=["monitoring"])


def _platform(p: Principal = Depends(require("audit.view"))) -> Principal:
    if not p.is_platform:
        raise HTTPException(403, "Platform administrators only")
    return p


@router.get("/security")
def security(hours: int = Query(24, ge=1, le=720), p: Principal = Depends(_platform),
             db: DbSession = Depends(get_db)):
    return svc.security_overview(db, hours)


@router.get("/scans")
def scans(status: ScanStatus | None = None, limit: int = Query(50, ge=1, le=200),
          p: Principal = Depends(_platform), db: DbSession = Depends(get_db)):
    return svc.scan_monitor(db, status, limit)


@router.get("/workers")
def workers(p: Principal = Depends(_platform), db: DbSession = Depends(get_db)):
    out = heartbeat.status()
    # The scan queue lives in the database (jobs are claimed with row locks), so depth comes from there, not from Redis.
    if out.get("reachable"):
        out["queue_depth"] = db.scalar(select(func.count()).select_from(ScanJob).where(ScanJob.status == ScanStatus.queued)) or 0
    return out


@router.get("/analytics")
def analytics(days: int = Query(14, ge=1, le=90), p: Principal = Depends(_platform),
              db: DbSession = Depends(get_db)):
    return svc.analytics(db, days)
