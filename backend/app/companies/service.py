"""Company lifecycle, subscription limits and statistics."""
from __future__ import annotations

import logging
import uuid
from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session as DbSession

from app.audit.logger import record
from app.companies.plans import PLANS
from app.core import mailer
from app.core.runtime_config import load_config
from app.core.security import as_utc, utcnow
from app.models.models import (
    Asset, AuditLog, Organization, OrgStatus, RemediationTask, Role, ScanJob, ScanStatus,
    Session, Subscription, User, UserRole, Vulnerability,
)

log = logging.getLogger(__name__)
S = OrgStatus

# status -> statuses it may move to
TRANSITIONS: dict[OrgStatus, set[OrgStatus]] = {
    S.pending: {S.active, S.rejected},
    S.active: {S.suspended, S.deactivated},
    S.suspended: {S.active, S.deactivated},
    S.deactivated: {S.active, S.deleted},
    S.rejected: {S.deleted},
    S.deleted: set(),
}


def best_effort_email(to: str, subject: str, body: str) -> bool:
    try:
        mailer.send_email(to, subject, body)
        return True
    except Exception:
        log.exception("company notification email failed")
        return False


def get_org(db: DbSession, org_id: uuid.UUID) -> Organization:
    org = db.get(Organization, org_id)
    if org is None:
        raise HTTPException(404, "Company not found")
    return org


def transition(db: DbSession, org: Organization, new: OrgStatus) -> None:
    if new not in TRANSITIONS[org.status]:
        raise HTTPException(409, f"A company that is {org.status.value} cannot become {new.value}")
    org.status = new


def revoke_org_sessions(db: DbSession, org_id: uuid.UUID) -> None:
    ids = select(User.id).where(User.organization_id == org_id)
    db.execute(update(Session).where(Session.user_id.in_(ids), Session.revoked_at.is_(None))
               .values(revoked_at=utcnow()))


# ---- subscriptions --------------------------------------------------------------
def current_subscription(db: DbSession, org_id: uuid.UUID) -> Subscription | None:
    now = utcnow()
    for sub in db.scalars(select(Subscription).where(Subscription.organization_id == org_id)
                          .order_by(Subscription.starts_at.desc(), Subscription.created_at.desc())):
        if as_utc(sub.starts_at) <= now and (sub.ends_at is None or as_utc(sub.ends_at) > now):
            return sub
    return None


def effective_plans(db: DbSession) -> dict[str, dict[str, int]]:
    """Built-in templates overlaid with any plan limits the Super Admin configured."""
    extra = {k: v.model_dump() for k, v in load_config(db, "plans").plans.items()}
    return {**PLANS, **extra}


def set_subscription(db: DbSession, org_id: uuid.UUID, plan: str, overrides: dict | None = None,
                     ends_at=None) -> Subscription:
    plans = effective_plans(db)
    if plan not in plans:
        raise HTTPException(422, f"Unknown plan. Choose one of: {', '.join(plans)}")
    limits = {**plans[plan], **{k: v for k, v in (overrides or {}).items() if v is not None}}
    now = utcnow()
    for old in db.scalars(select(Subscription).where(Subscription.organization_id == org_id,
                                                     Subscription.ends_at.is_(None))):
        old.ends_at = now
    sub = Subscription(organization_id=org_id, plan=plan, starts_at=now, ends_at=ends_at, **limits)
    db.add(sub)
    db.flush()
    return sub


def usage(db: DbSession, org_id: uuid.UUID) -> dict:
    month_start = utcnow().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    return {
        "users": db.scalar(select(func.count()).select_from(User).where(
            User.organization_id == org_id, User.is_active.is_(True))) or 0,
        "assets": db.scalar(select(func.count()).select_from(Asset).where(
            Asset.organization_id == org_id, Asset.retired_at.is_(None))) or 0,
        "scans_this_month": db.scalar(select(func.count()).select_from(ScanJob).where(
            ScanJob.organization_id == org_id, ScanJob.created_at >= month_start)) or 0,
    }


_LIMIT_FIELDS = {"users": ("users", "max_users"), "assets": ("assets", "max_assets"),
                 "scans": ("scans_this_month", "max_scans_per_month")}


def enforce_limit(db: DbSession, org_id: uuid.UUID, kind: str) -> None:
    """Deny by default: no active subscription means nothing new can be created."""
    sub = current_subscription(db, org_id)
    if sub is None:
        raise HTTPException(409, "This company has no active subscription")
    used_key, limit_attr = _LIMIT_FIELDS[kind]
    if usage(db, org_id)[used_key] >= getattr(sub, limit_attr):
        raise HTTPException(409, f"Subscription limit reached for {kind} ({getattr(sub, limit_attr)})")


# ---- presentation --------------------------------------------------------------
def org_out(db: DbSession, org: Organization, detail: bool = False) -> dict:
    out = {
        "id": str(org.id), "name": org.name, "legal_name": org.legal_name,
        "contact_email": org.contact_email, "status": org.status.value,
        "status_reason": org.status_reason, "created_at": org.created_at,
        "approved_at": org.approved_at,
    }
    if detail:
        sub = current_subscription(db, org.id)
        out.update({
            "permission_ceiling": sorted(org.permission_ceiling or []),
            "security_policy": org.security_policy or {},
            "subscription": None if sub is None else {
                "plan": sub.plan, "max_assets": sub.max_assets, "max_users": sub.max_users,
                "max_scans_per_month": sub.max_scans_per_month, "starts_at": sub.starts_at,
                "ends_at": sub.ends_at,
            },
            "usage": usage(db, org.id),
        })
    return out


def org_stats(db: DbSession, org_id: uuid.UUID) -> dict:
    def grouped(col, *where):
        rows = db.execute(select(col, func.count()).where(*where).group_by(col)).all()
        return {(k.value if hasattr(k, "value") else str(k)): n for k, n in rows}

    users_by_role = {
        name: n for name, n in db.execute(
            select(Role.name, func.count()).select_from(User)
            .join(UserRole, UserRole.user_id == User.id).join(Role, Role.id == UserRole.role_id)
            .where(User.organization_id == org_id, User.is_active.is_(True)).group_by(Role.name))
    }
    return {
        "users_by_role": users_by_role,
        "assets": db.scalar(select(func.count()).select_from(Asset).where(Asset.organization_id == org_id)) or 0,
        "scans_by_status": grouped(ScanJob.status, ScanJob.organization_id == org_id),
        "vulnerabilities_by_severity": grouped(
            Vulnerability.severity, Vulnerability.organization_id == org_id),
        "vulnerabilities_by_status": grouped(Vulnerability.status, Vulnerability.organization_id == org_id),
        "open_remediation_tasks": db.scalar(select(func.count()).select_from(RemediationTask).where(
            RemediationTask.organization_id == org_id, RemediationTask.status != "done")) or 0,
        "usage": usage(db, org_id),
    }


def platform_overview(db: DbSession) -> dict:
    now = utcnow()

    def count(model, *where):
        return db.scalar(select(func.count()).select_from(model).where(*where)) or 0

    by_status = {s.value: 0 for s in OrgStatus}
    for st, n in db.execute(select(Organization.status, func.count()).group_by(Organization.status)):
        by_status[st.value] = n
    return {
        "companies": {"total": sum(by_status.values()), **by_status},
        "users": {"total": count(User), "active": count(User, User.is_active.is_(True))},
        "scans": {
            "total": count(ScanJob),
            "running": count(ScanJob, ScanJob.status == ScanStatus.running),
            "last_30_days": count(ScanJob, ScanJob.created_at >= now - timedelta(days=30)),
        },
        "vulnerabilities": {
            "total": count(Vulnerability),
            "critical": count(Vulnerability, Vulnerability.severity == "critical"),
        },
        "security": {
            "failed_logins_24h": count(AuditLog, AuditLog.action == "login.failed",
                                       AuditLog.created_at >= now - timedelta(hours=24)),
            "locked_accounts": sum(
                1 for ts in db.scalars(select(User.locked_until).where(User.locked_until.is_not(None)))
                if as_utc(ts) > now),
        },
    }
