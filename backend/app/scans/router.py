"""Create, monitor and cancel scans. Creation passes the scope guard; the worker passes it again before running."""
from __future__ import annotations

import re
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.assets.router import PolicyIn
from app.audit.logger import record
from app.authz.deps import Principal, require, require_any
from app.companies import service as svc
from app.core.config import get_settings
from app.core.security import utcnow
from app.db.session import get_db
from app.models.models import Asset, ScanAuthorization, ScanJob, ScanResult, ScanStatus, User
from app.scanning import guard, source
from app.scanning.registry import MODULE, capabilities

router = APIRouter(tags=["scans"])
ACTIVE = (ScanStatus.queued, ScanStatus.running)
MAX_TARGETS = 20
_PORTS = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")


def _tenant(p: Principal):
    if p.is_platform:
        raise HTTPException(404, "Platform accounts do not belong to a company")
    return p.org_id


def _all(p: Principal) -> bool:
    return "scan.approve" in p.permissions


def _job(db: DbSession, p: Principal, job_id: uuid.UUID) -> ScanJob:
    j = db.get(ScanJob, job_id)
    if j is None or j.organization_id != _tenant(p) or (not _all(p) and j.created_by != p.user.id):
        raise HTTPException(404, "Scan not found")
    return j


def _out(db: DbSession, jobs: list[ScanJob]) -> list[dict]:
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.id.in_({j.asset_id for j in jobs})))} if jobs else {}
    users = {u.id: u.full_name for u in db.scalars(select(User).where(User.id.in_({j.created_by for j in jobs})))} if jobs else {}
    counts = dict(db.execute(select(ScanResult.scan_job_id, func.count()).where(ScanResult.scan_job_id.in_([j.id for j in jobs])).group_by(ScanResult.scan_job_id)).all()) if jobs else {}
    return [{
        "id": str(j.id), "asset_id": str(j.asset_id), "asset": assets[j.asset_id].name if j.asset_id in assets else None,
        "target": assets[j.asset_id].target if j.asset_id in assets else None, "authorization_id": str(j.authorization_id),
        "module": j.module, "methods": j.methods, "targets": j.targets, "status": j.status.value, "created_by": users.get(j.created_by),
        "created_at": j.created_at, "started_at": j.started_at, "finished_at": j.finished_at, "error": j.error,
        "cancel_requested": j.cancel_requested, "tool_runs": counts.get(j.id, 0),
    } for j in jobs]


class ScanIn(BaseModel):
    authorization_id: uuid.UUID
    methods: list[str] = Field(min_length=1, max_length=12)
    targets: list[str] | None = Field(default=None, max_length=MAX_TARGETS)
    tls_ports: list[int] | None = Field(default=None, max_length=10)
    ports: str | None = Field(default=None, max_length=120)
    upload_id: str | None = Field(default=None, max_length=40)
    timeout_seconds: int = Field(default=1800, ge=60, le=7200)


@router.get("/scans/capabilities")
def scan_capabilities(p: Principal = Depends(require_any("scan.create", "scan.execute", "scan.approve")), db: DbSession = Depends(get_db)):
    caps = capabilities(db)
    policy = PolicyIn(**(svc.get_org(db, _tenant(p)).security_policy or {}))
    for m, c in caps.items():
        c["allowed_by_policy"] = m in policy.allowed_methods
    return caps


@router.post("/scans/uploads", status_code=201)
def upload_source(file: UploadFile = File(...), p: Principal = Depends(require("scan.execute")), db: DbSession = Depends(get_db)):
    org = _tenant(p)
    if not get_settings().uploads_enabled:
        raise HTTPException(503, "Source-code uploads are disabled on this deployment (the API and the scan worker do not share storage)")
    if not (file.filename or "").lower().endswith(".zip"):
        raise HTTPException(422, "Upload a .zip archive of the source code")
    try:
        upload_id, info = source.save_upload(org, file.file)
    except source.ArchiveError as e:
        raise HTTPException(422, str(e)) from None
    record(db, "scan.source_uploaded", actor_id=p.user.id, organization_id=org, resource_type="source_upload", resource_id=upload_id, ip=p.ip, detail=info)
    db.commit()
    return {"upload_id": upload_id, **info}


@router.get("/scans")
def list_scans(status: ScanStatus | None = None, asset_id: uuid.UUID | None = None, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
               p: Principal = Depends(require("scan.execute")), db: DbSession = Depends(get_db)):
    stmt = select(ScanJob).where(ScanJob.organization_id == _tenant(p))
    if not _all(p):
        stmt = stmt.where(ScanJob.created_by == p.user.id)
    if status:
        stmt = stmt.where(ScanJob.status == status)
    if asset_id:
        stmt = stmt.where(ScanJob.asset_id == asset_id)
    return _out(db, list(db.scalars(stmt.order_by(ScanJob.created_at.desc()).limit(limit).offset(offset))))


@router.post("/scans", status_code=201)
def create_scan(body: ScanIn, p: Principal = Depends(require("scan.execute")), db: DbSession = Depends(get_db)):
    org = _tenant(p)
    authz = db.get(ScanAuthorization, body.authorization_id)
    if authz is None or authz.organization_id != org or (not _all(p) and authz.requested_by != p.user.id):
        raise HTTPException(404, "Scan authorization not found")
    asset = db.get(Asset, authz.asset_id)
    methods = sorted(set(body.methods))
    caps = capabilities(db)
    for m in methods:
        if m not in caps:
            raise HTTPException(422, f"Unknown scan method: {m}")
        if not caps[m]["available"]:
            raise HTTPException(409, f"{m} is not available: {caps[m]['reason']}")
    params: dict = {}
    if body.tls_ports:
        if any(not 1 <= x <= 65535 for x in body.tls_ports):
            raise HTTPException(422, "TLS ports must be between 1 and 65535")
        params["tls_ports"] = sorted(set(body.tls_ports))
    if body.ports:
        if not _PORTS.match(body.ports) or any(int(n) > 65535 or int(n) < 1 for n in re.findall(r"\d+", body.ports)):
            raise HTTPException(422, "Ports must look like 22,80,443 or 1-1024")
        params["ports"] = body.ports
    if "static_analysis" in methods:
        if not body.upload_id or not source.exists(org, body.upload_id):
            raise HTTPException(422, "Upload a source archive first and pass its upload_id")
        params["upload_id"] = body.upload_id
    elif body.upload_id:
        raise HTTPException(422, "upload_id is only used for static analysis")
    kind = asset.asset_type.value
    default = [asset.target] if kind in ("web_app", "api") else list(authz.authorized_ranges)
    targets = [t.strip() for t in (body.targets or default)]
    policy = PolicyIn(**(svc.get_org(db, org).security_policy or {}))
    try:
        guard.check_job(asset=asset, authz=authz, methods=methods, targets=targets, policy_methods=policy.allowed_methods, policy_rps=policy.max_requests_per_second)
    except guard.GuardError as e:
        record(db, "scan.blocked", actor_id=p.user.id, organization_id=org, resource_type="asset", resource_id=str(asset.id), outcome="denied", ip=p.ip, detail={"reason": str(e)})
        db.commit()
        raise HTTPException(409, str(e)) from None
    if db.scalar(select(func.count()).select_from(ScanJob).where(ScanJob.asset_id == asset.id, ScanJob.status.in_(ACTIVE))):
        raise HTTPException(409, "A scan for this asset is already queued or running")
    svc.enforce_limit(db, org, "scans")
    job = ScanJob(organization_id=org, asset_id=asset.id, authorization_id=authz.id, created_by=p.user.id,
                  module="web" if "web_baseline" in methods else MODULE[methods[0]], profile="custom", status=ScanStatus.queued,
                  timeout_seconds=body.timeout_seconds, methods=methods, targets=targets, params=params)
    db.add(job)
    db.flush()
    record(db, "scan.queued", actor_id=p.user.id, organization_id=org, resource_type="scan_job", resource_id=str(job.id), ip=p.ip,
           detail={"asset": asset.target, "methods": methods, "targets": targets})
    db.commit()
    return _out(db, [job])[0]


@router.get("/scans/{scan_id}")
def get_scan(scan_id: uuid.UUID, p: Principal = Depends(require("scan.execute")), db: DbSession = Depends(get_db)):
    j = _job(db, p, scan_id)
    out = _out(db, [j])[0]
    out["results"] = [{"id": str(r.id), "tool": r.tool, "tool_version": r.tool_version, "summary": r.summary, "log": r.log,
                       "raw_output_sha256": r.raw_output_sha256, "created_at": r.created_at}
                      for r in db.scalars(select(ScanResult).where(ScanResult.scan_job_id == j.id).order_by(ScanResult.created_at))]
    return out


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: uuid.UUID, p: Principal = Depends(require("scan.cancel")), db: DbSession = Depends(get_db)):
    j = _job(db, p, scan_id)
    if j.status not in ACTIVE:
        raise HTTPException(409, f"This scan is already {j.status.value}")
    if j.status == ScanStatus.queued:
        j.status, j.finished_at, j.error = ScanStatus.cancelled, utcnow(), "Cancelled before it started"
    else:
        j.cancel_requested = True                     # the worker stops at its next check
    record(db, "scan.cancel_requested", actor_id=p.user.id, organization_id=j.organization_id, resource_type="scan_job", resource_id=str(j.id), ip=p.ip)
    db.commit()
    return _out(db, [j])[0]
