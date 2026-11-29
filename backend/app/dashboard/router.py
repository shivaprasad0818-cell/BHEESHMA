"""Role-aware dashboard data for tenant users.

One endpoint; every section is included only if the caller holds the permission
that guards it (deny by default), and every query is filtered to the caller's
organization. Where a role should see less than the whole company the rule is
stated next to the query.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.authz.deps import Principal, get_principal
from app.companies import service as svc
from app.core.security import as_utc, utcnow
from app.db.session import get_db
from app.models.models import (
    Asset, AuditLog, RemediationTask, Report, ReportStatus, Role, ScanAuthorization, ScanJob,
    ScanStatus, Severity, User, UserRole, VulnStatus, Vulnerability,
)

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

# Findings a client-facing viewer may see: reviewed by the security team, not raw scanner output.
REVIEWED = (VulnStatus.confirmed, VulnStatus.in_remediation, VulnStatus.resolved, VulnStatus.accepted_risk)


def _count_by(db: DbSession, column, *where, keys=()) -> dict:
    rows = db.execute(select(column, func.count()).where(*where).group_by(column)).all()
    out = {k: 0 for k in keys}
    for key, n in rows:
        out[key.value if hasattr(key, "value") else str(key)] = n
    return out


@router.get("")
def dashboard(p: Principal = Depends(get_principal), db: DbSession = Depends(get_db)):
    if p.is_platform:
        raise HTTPException(404, "Platform accounts use /platform/overview")
    org, perms, uid = p.org_id, p.permissions, p.user.id
    has = lambda *codes: any(c in perms for c in codes)  # noqa: E731
    sections: dict = {}

    if "company.view" in perms:
        company = svc.get_org(db, org)
        sub = svc.current_subscription(db, org)
        sections["company"] = {
            "name": company.name, "status": company.status.value,
            "subscription": None if sub is None else {
                "plan": sub.plan, "max_users": sub.max_users, "max_assets": sub.max_assets,
                "max_scans_per_month": sub.max_scans_per_month, "ends_at": sub.ends_at},
            "usage": svc.usage(db, org),
        }

    if "vulnerability.view" in perms:
        reviewed_only = p.top_role == "viewer"
        where = [Vulnerability.organization_id == org]
        if reviewed_only:
            where.append(Vulnerability.status.in_(REVIEWED))
        by_sev = _count_by(db, Vulnerability.severity, *where, keys=[s.value for s in Severity])
        by_status = _count_by(db, Vulnerability.status, *where, keys=[s.value for s in VulnStatus if not reviewed_only or s in REVIEWED])
        sections["vulnerabilities"] = {
            "total": sum(by_sev.values()), "by_severity": by_sev, "by_status": by_status,
            "needs_attention": db.scalar(select(func.count()).select_from(Vulnerability).where(
                *where, Vulnerability.severity.in_([Severity.critical, Severity.high]),
                Vulnerability.status.in_([VulnStatus.open, VulnStatus.confirmed, VulnStatus.in_remediation]))) or 0,
            "awaiting_triage": 0 if reviewed_only else by_status.get("open", 0),
            "reviewed_only": reviewed_only,
        }

    if has("scan.create", "scan.approve", "scan.execute"):
        # Managers and admins see the company's scans; testers only the scans they created.
        mine_only = "scan.approve" not in perms
        where = [ScanJob.organization_id == org] + ([ScanJob.created_by == uid] if mine_only else [])
        recent = db.execute(select(ScanJob, Asset.target).join(Asset, Asset.id == ScanJob.asset_id)
                            .where(*where).order_by(ScanJob.created_at.desc()).limit(6)).all()
        sections["scans"] = {
            "scope": "mine" if mine_only else "company",
            "by_status": _count_by(db, ScanJob.status, *where, keys=[s.value for s in ScanStatus]),
            "recent": [{"id": str(j.id), "target": t, "module": j.module, "status": j.status.value,
                        "created_at": j.created_at} for j, t in recent],
        }

    if "scan.approve" in perms:
        sections["pending_authorizations"] = db.scalar(select(func.count()).select_from(ScanAuthorization).where(
            ScanAuthorization.organization_id == org, ScanAuthorization.status == ScanStatus.requested)) or 0

    if "asset.view" in perms:
        sections["assets"] = {
            "total": db.scalar(select(func.count()).select_from(Asset).where(Asset.organization_id == org, Asset.retired_at.is_(None))) or 0,
            "by_authorization": _count_by(db, Asset.authorization_status, Asset.organization_id == org, Asset.retired_at.is_(None),
                                          keys=["unverified", "pending", "verified", "revoked"]),
            "high_criticality": db.scalar(select(func.count()).select_from(Asset).where(
                Asset.organization_id == org, Asset.retired_at.is_(None), Asset.criticality >= 4)) or 0,
        }

    if has("remediation.manage", "vulnerability.view"):
        base = [RemediationTask.organization_id == org]
        by_status = _count_by(db, RemediationTask.status, *base)
        total = sum(by_status.values())
        done = by_status.get("done", 0)
        overdue = sum(1 for due, st in db.execute(select(RemediationTask.due_date, RemediationTask.status).where(*base))
                      if due is not None and st != "done" and as_utc(due) < utcnow())
        sections["remediation"] = {"total": total, "done": done, "open": total - done, "overdue": overdue,
                                   "progress_pct": round(100 * done / total) if total else None}

    if has("report.download", "report.generate", "report.submit", "report.approve"):
        full = has("report.generate", "report.submit", "report.approve")
        where = [Report.organization_id == org] + ([] if full else [Report.status.in_([ReportStatus.approved, ReportStatus.released])])
        sections["reports"] = {"by_status": _count_by(db, Report.status, *where, keys=[s.value for s in ReportStatus]),
                               "restricted_to_approved": not full}

    if "user.view" in perms:
        users = db.execute(select(Role.name, func.count()).select_from(User)
                           .join(UserRole, UserRole.user_id == User.id).join(Role, Role.id == UserRole.role_id)
                           .where(User.organization_id == org, User.is_active.is_(True)).group_by(Role.name)).all()
        locked = sum(1 for ts in db.scalars(select(User.locked_until).where(
            User.organization_id == org, User.locked_until.is_not(None))) if as_utc(ts) > utcnow())
        sections["team"] = {"by_role": dict(users), "total": sum(n for _, n in users), "locked": locked}

    if "audit.view" in perms:
        rows = list(db.scalars(select(AuditLog).where(AuditLog.organization_id == org).order_by(AuditLog.id.desc()).limit(8)))
        actors = {u.id: u.full_name for u in db.scalars(select(User).where(User.id.in_({r.actor_id for r in rows if r.actor_id})))} if rows else {}
        sections["activity"] = [{"at": r.created_at, "action": r.action, "outcome": r.outcome,
                                 "actor": actors.get(r.actor_id)} for r in rows]

    return {"role": p.top_role, "user": p.user.full_name, "sections": sections}
