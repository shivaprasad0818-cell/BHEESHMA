"""Findings produced by scans: list, inspect with evidence, and triage."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import case, select
from sqlalchemy.orm import Session as DbSession

from app.audit.logger import record
from app.authz.deps import Principal, require
from app.core.security import utcnow
from app.db.session import get_db
from app.models.models import Asset, Severity, VulnStatus, Vulnerability, VulnerabilityEvidence

router = APIRouter(tags=["vulnerabilities"])
REVIEWED = (VulnStatus.confirmed, VulnStatus.in_remediation, VulnStatus.resolved, VulnStatus.accepted_risk)
S = VulnStatus
TRANSITIONS = {
    S.open: {S.confirmed, S.false_positive, S.accepted_risk}, S.confirmed: {S.in_remediation, S.false_positive, S.accepted_risk, S.resolved},
    S.in_remediation: {S.resolved, S.confirmed}, S.resolved: {S.open}, S.accepted_risk: {S.open}, S.false_positive: {S.open},
}
NEEDS_NOTE = {S.false_positive, S.accepted_risk}
SEV_ORDER = case({Severity.critical: 0, Severity.high: 1, Severity.medium: 2, Severity.low: 3, Severity.info: 4}, value=Vulnerability.severity)


def _tenant(p: Principal):
    if p.is_platform:
        raise HTTPException(404, "Platform accounts do not belong to a company")
    return p.org_id


def _viewer_only(p: Principal) -> bool:
    return "vulnerability.update" not in p.permissions     # read-only roles see only reviewed findings


def _get(db: DbSession, p: Principal, vid: uuid.UUID) -> Vulnerability:
    v = db.get(Vulnerability, vid)
    if v is None or v.organization_id != _tenant(p) or (_viewer_only(p) and v.status not in REVIEWED):
        raise HTTPException(404, "Finding not found")
    return v


def _out(v: Vulnerability, asset: Asset | None) -> dict:
    return {"id": str(v.id), "title": v.title, "severity": v.severity.value, "status": v.status.value, "asset_id": str(v.asset_id),
            "asset": asset.name if asset else None, "target": asset.target if asset else None, "cwe_id": v.cwe_id, "cve_ids": v.cve_ids,
            "verified": v.verified, "first_seen_at": v.first_seen_at, "last_seen_at": v.last_seen_at, "resolved_at": v.resolved_at}


@router.get("/vulnerabilities")
def list_vulns(severity: Severity | None = None, status: VulnStatus | None = None, asset_id: uuid.UUID | None = None, q: str | None = None,
               limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
               p: Principal = Depends(require("vulnerability.view")), db: DbSession = Depends(get_db)):
    stmt = select(Vulnerability).where(Vulnerability.organization_id == _tenant(p))
    if _viewer_only(p):
        stmt = stmt.where(Vulnerability.status.in_(REVIEWED))
    if severity:
        stmt = stmt.where(Vulnerability.severity == severity)
    if status:
        stmt = stmt.where(Vulnerability.status == status)
    if asset_id:
        stmt = stmt.where(Vulnerability.asset_id == asset_id)
    if q:
        stmt = stmt.where(Vulnerability.title.ilike(f"%{q.strip()}%"))
    rows = list(db.scalars(stmt.order_by(SEV_ORDER, Vulnerability.last_seen_at.desc()).limit(limit).offset(offset)))
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.id.in_({v.asset_id for v in rows})))} if rows else {}
    return [_out(v, assets.get(v.asset_id)) for v in rows]


@router.get("/vulnerabilities/{vid}")
def get_vuln(vid: uuid.UUID, p: Principal = Depends(require("vulnerability.view")), db: DbSession = Depends(get_db)):
    v = _get(db, p, vid)
    ev = db.scalars(select(VulnerabilityEvidence).where(VulnerabilityEvidence.vulnerability_id == v.id).order_by(VulnerabilityEvidence.created_at.desc()).limit(20))
    return {**_out(v, db.get(Asset, v.asset_id)), "description": v.description, "ai_assessment": v.ai_assessment,
            "evidence": [{"id": str(e.id), "kind": e.kind, "content": e.content, "sha256": e.sha256, "created_at": e.created_at} for e in ev],
            "allowed_transitions": sorted(t.value for t in TRANSITIONS[v.status]) if not _viewer_only(p) else []}


class StatusIn(BaseModel):
    status: VulnStatus
    note: str | None = Field(default=None, max_length=1000)


@router.patch("/vulnerabilities/{vid}/status")
def set_status(vid: uuid.UUID, body: StatusIn, p: Principal = Depends(require("vulnerability.update")), db: DbSession = Depends(get_db)):
    v = _get(db, p, vid)
    if body.status not in TRANSITIONS[v.status]:
        raise HTTPException(409, f"A {v.status.value.replace('_', ' ')} finding cannot move to {body.status.value.replace('_', ' ')}")
    if body.status in NEEDS_NOTE and len((body.note or "").strip()) < 5:
        raise HTTPException(422, "Explain the decision in the note")
    old = v.status
    v.status = body.status
    v.resolved_at = utcnow() if body.status == S.resolved else None
    if body.note:
        db.add(VulnerabilityEvidence(organization_id=v.organization_id, vulnerability_id=v.id, kind="note", content=f"{old.value} -> {body.status.value}: {body.note.strip()}",
                                     uploaded_by=p.user.id))
    record(db, "vulnerability.status_changed", actor_id=p.user.id, organization_id=v.organization_id, resource_type="vulnerability", resource_id=str(v.id), ip=p.ip,
           detail={"from": old.value, "to": body.status.value})
    db.commit()
    return _out(v, db.get(Asset, v.asset_id))
