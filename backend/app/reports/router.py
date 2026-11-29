"""Report workflow: draft -> submitted -> approved -> released, with downloads rendered from a hashed snapshot."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.audit.logger import record
from app.authz.deps import Principal, require, require_any
from app.core.security import utcnow
from app.db.session import get_db
from app.models.models import Asset, Organization, Report, ReportStatus, ScanJob, User
from app.reports import build

router = APIRouter(tags=["reports"])
S = ReportStatus
WORKFLOW_PERMS = ("report.generate", "report.submit", "report.approve")


def _tenant(p: Principal):
    if p.is_platform:
        raise HTTPException(404, "Platform accounts do not belong to a company")
    return p.org_id


def _workflow(p: Principal) -> bool:
    return any(x in p.permissions for x in WORKFLOW_PERMS)


def _get(db: DbSession, p: Principal, rid: uuid.UUID) -> Report:
    r = db.get(Report, rid)
    if r is None or r.organization_id != _tenant(p) or (not _workflow(p) and r.status != S.released):
        raise HTTPException(404, "Report not found")
    return r


def _actions(r: Report, p: Principal) -> list[str]:
    a = []
    if r.status == S.draft:
        if "report.submit" in p.permissions or "report.generate" in p.permissions:
            a.append("submit")
        if "report.generate" in p.permissions:
            a.append("delete")
    if "report.approve" in p.permissions:
        if r.status == S.submitted and p.user.id not in (r.generated_by, r.submitted_by):
            a.append("approve")
        if r.status in (S.submitted, S.approved):
            a.append("reject")
        if r.status == S.approved:
            a.append("release")
    return a


def _out(db: DbSession, r: Report, p: Principal) -> dict:
    names = {u.id: (u.full_name or u.email) for u in db.scalars(select(User).where(User.id.in_([x for x in (r.generated_by, r.submitted_by, r.approved_by, r.released_by) if x])))}
    n = lambda i: names.get(i) if i else None
    return {"id": str(r.id), "title": r.title, "status": r.status.value, "created_at": r.created_at, "generated_by": n(r.generated_by), "submitted_by": n(r.submitted_by),
            "submitted_at": r.submitted_at, "approved_by": n(r.approved_by), "approved_at": r.approved_at, "released_by": n(r.released_by), "released_at": r.released_at,
            "review_note": r.review_note, "include_unreviewed": r.include_unreviewed, "scan_job_id": str(r.scan_job_id) if r.scan_job_id else None,
            "asset_id": str(r.asset_id) if r.asset_id else None, "content_sha256": r.content_sha256, "actions": _actions(r, p)}


class ReportIn(BaseModel):
    title: str = Field(min_length=3, max_length=300)
    scan_job_id: uuid.UUID | None = None
    asset_id: uuid.UUID | None = None
    include_unreviewed: bool = False


@router.post("/reports", status_code=201)
def create(body: ReportIn, p: Principal = Depends(require("report.generate")), db: DbSession = Depends(get_db)):
    org_id = _tenant(p)
    if body.scan_job_id:
        j = db.get(ScanJob, body.scan_job_id)
        if j is None or j.organization_id != org_id:
            raise HTTPException(404, "Scan not found")
    if body.asset_id and ((a := db.get(Asset, body.asset_id)) is None or a.organization_id != org_id):
        raise HTTPException(404, "Asset not found")
    org = db.get(Organization, org_id)
    snap = build.snapshot(db, org, p.user, body.title.strip(), body.scan_job_id, body.asset_id, body.include_unreviewed)
    r = Report(organization_id=org_id, title=body.title.strip(), generated_by=p.user.id, scan_job_id=body.scan_job_id, asset_id=body.asset_id,
               include_unreviewed=body.include_unreviewed)
    db.add(r); db.flush()
    ref, digest, inline = build.save(org_id, r.id, snap)
    r.file_refs, r.content_sha256, r.snapshot_json = {"snapshot": ref}, digest, inline
    record(db, "report.generated", actor_id=p.user.id, organization_id=org_id, resource_type="report", resource_id=str(r.id), ip=p.ip,
           detail={"findings": snap["total"], "include_unreviewed": body.include_unreviewed})
    db.commit()
    return _out(db, r, p)


@router.get("/reports")
def list_reports(limit: int = Query(50, ge=1, le=200), p: Principal = Depends(require("report.download")), db: DbSession = Depends(get_db)):
    stmt = select(Report).where(Report.organization_id == _tenant(p))
    if not _workflow(p):
        stmt = stmt.where(Report.status == S.released)
    return [_out(db, r, p) for r in db.scalars(stmt.order_by(Report.created_at.desc()).limit(limit))]


@router.get("/reports/{rid}")
def detail(rid: uuid.UUID, p: Principal = Depends(require("report.download")), db: DbSession = Depends(get_db)):
    r = _get(db, p, rid)
    try:
        snap = build.load((r.file_refs or {}).get("snapshot"), r.content_sha256, r.snapshot_json)
    except build.IntegrityError as e:
        raise HTTPException(500, str(e)) from None
    return {**_out(db, r, p), "counts": snap["counts"], "total": snap["total"], "assets": snap["scope"]["assets"],
            "findings": [{"title": f["title"], "severity": f["severity"], "status": f["status"], "asset": f["asset"]} for f in snap["findings"]]}


def _move(db, p, rid, action, allowed_from, to, perms, note=None):
    r = _get(db, p, rid)
    if action not in _actions(r, p):
        if r.status not in allowed_from:
            raise HTTPException(409, f"A {r.status.value} report cannot be {action}ed" if action != "reject" else f"A {r.status.value} report cannot be returned to draft")
        if action == "approve" and "report.approve" in p.permissions:
            raise HTTPException(403, "You cannot approve a report you generated or submitted")
        raise HTTPException(403, "You do not have permission for this action")
    old = r.status
    r.status = to
    now = utcnow()
    if action == "submit":
        r.submitted_by, r.submitted_at, r.review_note = p.user.id, now, None
    elif action == "approve":
        r.approved_by, r.approved_at = p.user.id, now
    elif action == "release":
        r.released_by, r.released_at = p.user.id, now
    elif action == "reject":
        r.review_note, r.approved_by, r.approved_at = note, None, None
    record(db, f"report.{action}", actor_id=p.user.id, organization_id=r.organization_id, resource_type="report", resource_id=str(r.id), ip=p.ip,
           detail={"from": old.value, "to": to.value})
    db.commit()
    return _out(db, r, p)


@router.post("/reports/{rid}/submit")
def submit(rid: uuid.UUID, p: Principal = Depends(require_any("report.submit", "report.generate")), db: DbSession = Depends(get_db)):
    return _move(db, p, rid, "submit", (S.draft,), S.submitted, None)


@router.post("/reports/{rid}/approve")
def approve(rid: uuid.UUID, p: Principal = Depends(require("report.approve")), db: DbSession = Depends(get_db)):
    return _move(db, p, rid, "approve", (S.submitted,), S.approved, None)


@router.post("/reports/{rid}/release")
def release(rid: uuid.UUID, p: Principal = Depends(require("report.approve")), db: DbSession = Depends(get_db)):
    return _move(db, p, rid, "release", (S.approved,), S.released, None)


class RejectIn(BaseModel):
    note: str = Field(min_length=5, max_length=1000)


@router.post("/reports/{rid}/reject")
def reject(rid: uuid.UUID, body: RejectIn, p: Principal = Depends(require("report.approve")), db: DbSession = Depends(get_db)):
    return _move(db, p, rid, "reject", (S.submitted, S.approved), S.draft, None, body.note.strip())


@router.delete("/reports/{rid}")
def delete(rid: uuid.UUID, p: Principal = Depends(require("report.generate")), db: DbSession = Depends(get_db)):
    r = _get(db, p, rid)
    if r.status != S.draft:
        raise HTTPException(409, "Only draft reports can be deleted")
    record(db, "report.deleted", actor_id=p.user.id, organization_id=r.organization_id, resource_type="report", resource_id=str(r.id), ip=p.ip)
    if r.file_refs.get("snapshot") not in (None, "db"):
        try:
            (build.report_dir() / r.file_refs["snapshot"]).unlink(missing_ok=True)
        except OSError:
            pass
    db.delete(r)
    db.commit()
    return {"message": "Draft deleted"}


@router.get("/reports/{rid}/download")
def download(rid: uuid.UUID, format: str = Query("pdf", pattern="^(pdf|html|csv)$"), p: Principal = Depends(require("report.download")), db: DbSession = Depends(get_db)):
    r = _get(db, p, rid)
    try:
        snap = build.load((r.file_refs or {}).get("snapshot"), r.content_sha256, r.snapshot_json)
    except build.IntegrityError as e:
        record(db, "report.integrity_failure", actor_id=p.user.id, organization_id=r.organization_id, resource_type="report", resource_id=str(r.id), outcome="failure", ip=p.ip)
        db.commit()
        raise HTTPException(500, str(e)) from None
    fn, mime = build.RENDER[format]
    data = fn(snap, r.status.value)
    record(db, "report.downloaded", actor_id=p.user.id, organization_id=r.organization_id, resource_type="report", resource_id=str(r.id), ip=p.ip,
           detail={"format": format, "status": r.status.value})
    db.commit()
    return Response(data, media_type=mime, headers={"Content-Disposition": f'attachment; filename="bheeshma-report-{str(r.id)[:8]}.{format}"',
                                                    "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox", "Cache-Control": "no-store"})
