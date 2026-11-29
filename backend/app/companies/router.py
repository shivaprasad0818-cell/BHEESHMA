"""Company (tenant) management.

Platform-only operations (create, approve, reject, suspend, delete, ceiling,
subscription, administrators) require platform permissions that a tenant user
can never hold. Company Admins get read access to their own company and the
right to configure their own security policy.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, EmailStr, Field, model_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.audit.logger import record
from app.authz.deps import Principal, require
from app.authz.permissions import DEFAULT_TENANT_CEILING, PERMISSIONS, PLATFORM_ONLY
from app.companies import service as svc
from app.companies.plans import PLANS
from app.core import mailer
from app.core.scan_policy import MAX_REQUESTS_PER_SECOND, SAFE_SCAN_METHODS
from app.core.security import hash_password, utcnow
from app.db.session import get_db
from app.models.models import (
    Organization, OrgStatus, ScanJob, ScanStatus, User, UserRole, Role,
)
from app.users.router import _invite_link, _set_role

router = APIRouter(tags=["companies"])
SAFE_CEILING_PERMS = set(PERMISSIONS) - PLATFORM_ONLY


# ---- schemas -----------------------------------------------------------------
class Limits(BaseModel):
    max_assets: int | None = Field(default=None, ge=0, le=100_000)
    max_scans_per_month: int | None = Field(default=None, ge=0, le=1_000_000)
    max_users: int | None = Field(default=None, ge=1, le=100_000)


class CompanyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    legal_name: str | None = Field(default=None, max_length=300)
    contact_email: EmailStr
    plan: str = "trial"
    admin_email: EmailStr
    admin_full_name: str = Field(min_length=2, max_length=200)


class CompanyUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    legal_name: str | None = Field(default=None, max_length=300)
    contact_email: EmailStr | None = None
    permission_ceiling: list[str] | None = None


class ApproveIn(Limits):
    plan: str = "trial"


class ReasonIn(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


class OptionalReason(BaseModel):
    reason: str | None = Field(default=None, max_length=500)


class SubscriptionIn(Limits):
    plan: str
    ends_at: datetime | None = None


class AdminAssign(BaseModel):
    user_id: uuid.UUID | None = None
    email: EmailStr | None = None
    full_name: str | None = Field(default=None, min_length=2, max_length=200)

    @model_validator(mode="after")
    def _one_mode(self):
        if (self.user_id is None) == (self.email is None):
            raise ValueError("Provide either user_id (existing user) or email + full_name (new user)")
        if self.email and not self.full_name:
            raise ValueError("full_name is required when inviting a new administrator")
        return self


class PolicyIn(BaseModel):
    require_mfa: bool = False
    max_requests_per_second: int = Field(default=10, ge=1, le=MAX_REQUESTS_PER_SECOND)
    allowed_methods: list[str] = Field(default_factory=lambda: list(SAFE_SCAN_METHODS))
    ai_analysis_enabled: bool = False

    @model_validator(mode="after")
    def _methods_known(self):
        bad = sorted(set(self.allowed_methods) - set(SAFE_SCAN_METHODS))
        if bad:
            raise ValueError(f"Unsupported scan methods: {', '.join(bad)}")
        if not self.allowed_methods:
            raise ValueError("At least one scan method must be allowed")
        return self


# ---- helpers -----------------------------------------------------------------
def _scoped_org(db: DbSession, p: Principal, org_id: uuid.UUID) -> Organization:
    """Tenants can only ever see their own company; anything else is a 404."""
    if not p.is_platform and org_id != p.org_id:
        raise HTTPException(404, "Company not found")
    return svc.get_org(db, org_id)


def _unique_name(db: DbSession, name: str, exclude: uuid.UUID | None = None) -> None:
    q = select(Organization.id).where(Organization.name == name.strip())
    if exclude:
        q = q.where(Organization.id != exclude)
    if db.scalar(q):
        raise HTTPException(409, "A company with this name already exists")


def _new_invited_admin(db: DbSession, org: Organization, email: str, full_name: str,
                       assigned_by: uuid.UUID) -> User:
    import secrets
    email = email.lower()
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(409, "An account with this email already exists")
    user = User(organization_id=org.id, email=email, full_name=full_name.strip(),
                password_hash=hash_password(secrets.token_urlsafe(32)))
    db.add(user)
    db.flush()
    _set_role(db, user, "company_admin", assigned_by)
    return user


def _send_invite(user: User) -> bool:
    return svc.best_effort_email(
        user.email, "You have been invited to BHEESHMA",
        f"Set your password to activate your account: {_invite_link(user)}")


def _audit(db, p: Principal, action: str, org: Organization, detail: dict | None = None):
    record(db, action, actor_id=p.user.id, organization_id=org.id, resource_type="organization",
           resource_id=str(org.id), ip=p.ip, detail=detail or {})


# ---- platform: list / create / read / update ------------------------------------
@router.post("/companies", status_code=201)
def create_company(body: CompanyCreate, p: Principal = Depends(require("company.create")),
                   db: DbSession = Depends(get_db)):
    mailer.ensure_configured()
    plans = svc.effective_plans(db)
    if body.plan not in plans:
        raise HTTPException(422, f"Unknown plan. Choose one of: {', '.join(plans)}")
    _unique_name(db, body.name)
    org = Organization(
        name=body.name.strip(), legal_name=body.legal_name, contact_email=body.contact_email.lower(),
        status=OrgStatus.active, permission_ceiling=list(DEFAULT_TENANT_CEILING),
        approved_by=p.user.id, approved_at=utcnow(),
    )
    db.add(org)
    db.flush()
    svc.set_subscription(db, org.id, body.plan)
    admin = _new_invited_admin(db, org, body.admin_email, body.admin_full_name, p.user.id)
    _audit(db, p, "company.created", org, {"plan": body.plan, "admin": admin.email})
    db.commit()
    return {**svc.org_out(db, org, detail=True), "administrator": admin.email,
            "invitation_sent": _send_invite(admin)}


@router.get("/companies")
def list_companies(status: OrgStatus | None = None, limit: int = Query(50, ge=1, le=200),
                   offset: int = Query(0, ge=0), p: Principal = Depends(require("company.view")),
                   db: DbSession = Depends(get_db)):
    if not p.is_platform:  # a tenant's "list" is just their own company
        return [svc.org_out(db, svc.get_org(db, p.org_id))]
    q = select(Organization).order_by(Organization.created_at.desc())
    if status:
        q = q.where(Organization.status == status)
    rows = db.scalars(q.limit(limit).offset(offset))
    counts = dict(db.execute(select(User.organization_id, func.count()).group_by(User.organization_id)).all())
    return [{**svc.org_out(db, o), "user_count": counts.get(o.id, 0)} for o in rows]


@router.get("/companies/me")
def my_company(p: Principal = Depends(require("company.view")), db: DbSession = Depends(get_db)):
    if p.is_platform:
        raise HTTPException(404, "Platform accounts do not belong to a company")
    return svc.org_out(db, svc.get_org(db, p.org_id), detail=True)


@router.get("/companies/{org_id}")
def get_company(org_id: uuid.UUID, p: Principal = Depends(require("company.view")),
                db: DbSession = Depends(get_db)):
    return svc.org_out(db, _scoped_org(db, p, org_id), detail=True)


@router.get("/companies/{org_id}/stats")
def company_stats(org_id: uuid.UUID, p: Principal = Depends(require("company.view")),
                  db: DbSession = Depends(get_db)):
    org = _scoped_org(db, p, org_id)
    return {"company": org.name, **svc.org_stats(db, org.id)}


@router.patch("/companies/{org_id}")
def update_company(org_id: uuid.UUID, body: CompanyUpdate,
                   p: Principal = Depends(require("company.update")), db: DbSession = Depends(get_db)):
    org = svc.get_org(db, org_id)
    if org.status == OrgStatus.deleted:
        raise HTTPException(409, "A deleted company cannot be edited")
    changes: dict = {}
    if body.name is not None and body.name.strip() != org.name:
        _unique_name(db, body.name, exclude=org.id)
        changes["name"] = {"from": org.name, "to": body.name.strip()}
        org.name = body.name.strip()
    if body.legal_name is not None:
        org.legal_name = body.legal_name
        changes["legal_name"] = True
    if body.contact_email is not None:
        org.contact_email = body.contact_email.lower()
        changes["contact_email"] = True
    if body.permission_ceiling is not None:
        unknown = sorted(set(body.permission_ceiling) - SAFE_CEILING_PERMS)
        if unknown:
            raise HTTPException(422, f"Not assignable to a company: {', '.join(unknown)}")
        old = set(org.permission_ceiling or [])
        org.permission_ceiling = sorted(set(body.permission_ceiling))
        changes["permission_ceiling"] = {"added": sorted(set(org.permission_ceiling) - old),
                                         "removed": sorted(old - set(org.permission_ceiling))}
    _audit(db, p, "company.updated", org, changes)
    db.commit()
    return svc.org_out(db, org, detail=True)


# ---- platform: lifecycle -------------------------------------------------------
@router.post("/companies/{org_id}/approve")
def approve_company(org_id: uuid.UUID, body: ApproveIn,
                    p: Principal = Depends(require("company.update", "subscription.manage")),
                    db: DbSession = Depends(get_db)):
    org = svc.get_org(db, org_id)
    plans = svc.effective_plans(db)
    if body.plan not in plans:
        raise HTTPException(422, f"Unknown plan. Choose one of: {', '.join(plans)}")
    svc.transition(db, org, OrgStatus.active)
    org.approved_by, org.approved_at, org.status_reason = p.user.id, utcnow(), None
    sub = svc.set_subscription(db, org.id, body.plan, body.model_dump(exclude={"plan"}))
    _audit(db, p, "company.approved", org, {"plan": sub.plan})
    db.commit()
    svc.best_effort_email(org.contact_email, "Your BHEESHMA company registration was approved",
                          f"{org.name} is now active. You can sign in.")
    return svc.org_out(db, org, detail=True)


@router.post("/companies/{org_id}/reject")
def reject_company(org_id: uuid.UUID, body: ReasonIn, p: Principal = Depends(require("company.update")),
                   db: DbSession = Depends(get_db)):
    org = svc.get_org(db, org_id)
    svc.transition(db, org, OrgStatus.rejected)
    org.status_reason = body.reason
    _audit(db, p, "company.rejected", org, {"reason": body.reason})
    db.commit()
    svc.best_effort_email(org.contact_email, "Your BHEESHMA company registration",
                          f"{org.name} was not approved. Reason: {body.reason}")
    return svc.org_out(db, org)


def _lifecycle(org_id: uuid.UUID, target: OrgStatus, action: str, body: OptionalReason,
               p: Principal, db: DbSession) -> dict:
    org = svc.get_org(db, org_id)
    if target == OrgStatus.active and svc.current_subscription(db, org.id) is None:
        raise HTTPException(409, "Assign a subscription before activating this company")
    svc.transition(db, org, target)
    org.status_reason = body.reason
    if target != OrgStatus.active:
        svc.revoke_org_sessions(db, org.id)
    _audit(db, p, action, org, {"reason": body.reason})
    db.commit()
    return svc.org_out(db, org)


@router.post("/companies/{org_id}/suspend")
def suspend(org_id: uuid.UUID, body: OptionalReason = OptionalReason(),
            p: Principal = Depends(require("company.suspend")), db: DbSession = Depends(get_db)):
    return _lifecycle(org_id, OrgStatus.suspended, "company.suspended", body, p, db)


@router.post("/companies/{org_id}/activate")
def activate(org_id: uuid.UUID, body: OptionalReason = OptionalReason(),
             p: Principal = Depends(require("company.suspend")), db: DbSession = Depends(get_db)):
    return _lifecycle(org_id, OrgStatus.active, "company.activated", body, p, db)


@router.post("/companies/{org_id}/deactivate")
def deactivate(org_id: uuid.UUID, body: OptionalReason = OptionalReason(),
               p: Principal = Depends(require("company.suspend")), db: DbSession = Depends(get_db)):
    return _lifecycle(org_id, OrgStatus.deactivated, "company.deactivated", body, p, db)


@router.delete("/companies/{org_id}")
def delete_company(org_id: uuid.UUID, confirm_name: str = Query(...),
                   p: Principal = Depends(require("company.delete")), db: DbSession = Depends(get_db)):
    """Soft delete. Findings, reports and the audit trail are retained; the company
    can no longer sign in. Safeguards: the company must already be deactivated (or
    rejected), no scan may be queued or running, and the exact name must be typed."""
    org = svc.get_org(db, org_id)
    if confirm_name != org.name:
        raise HTTPException(422, "confirm_name must exactly match the company name")
    if org.status not in (OrgStatus.deactivated, OrgStatus.rejected):
        raise HTTPException(409, "Deactivate the company before deleting it")
    live = db.scalar(select(func.count()).select_from(ScanJob).where(
        ScanJob.organization_id == org.id,
        ScanJob.status.in_([ScanStatus.queued, ScanStatus.running, ScanStatus.approved])))
    if live:
        raise HTTPException(409, f"{live} scan(s) are still queued or running")
    svc.transition(db, org, OrgStatus.deleted)
    org.deleted_at = utcnow()
    for u in db.scalars(select(User).where(User.organization_id == org.id)):
        u.is_active = False
    svc.revoke_org_sessions(db, org.id)
    _audit(db, p, "company.deleted", org, {"retained": "findings, reports, audit trail"})
    db.commit()
    return {"message": "Company deleted. Its data is retained under the platform retention policy."}


# ---- platform: subscription and administrators ----------------------------------------
@router.put("/companies/{org_id}/subscription")
def put_subscription(org_id: uuid.UUID, body: SubscriptionIn,
                     p: Principal = Depends(require("subscription.manage")),
                     db: DbSession = Depends(get_db)):
    org = svc.get_org(db, org_id)
    if org.status == OrgStatus.deleted:
        raise HTTPException(409, "A deleted company cannot be changed")
    sub = svc.set_subscription(db, org.id, body.plan, body.model_dump(exclude={"plan", "ends_at"}),
                               ends_at=body.ends_at)
    _audit(db, p, "subscription.changed", org, {
        "plan": sub.plan, "max_assets": sub.max_assets, "max_users": sub.max_users,
        "max_scans_per_month": sub.max_scans_per_month})
    db.commit()
    return svc.org_out(db, org, detail=True)


@router.post("/companies/{org_id}/administrators", status_code=201)
def assign_administrator(org_id: uuid.UUID, body: AdminAssign,
                         p: Principal = Depends(require("company.update", "user.assign_role")),
                         db: DbSession = Depends(get_db)):
    org = svc.get_org(db, org_id)
    if org.status != OrgStatus.active:
        raise HTTPException(409, "Administrators can only be assigned to an active company")
    if body.user_id:
        user = db.get(User, body.user_id)
        if user is None or user.organization_id != org.id:  # must already belong to this company
            raise HTTPException(404, "User not found in this company")
        _set_role(db, user, "company_admin", p.user.id)
        sent = None
    else:
        mailer.ensure_configured()
        svc.enforce_limit(db, org.id, "users")
        user = _new_invited_admin(db, org, body.email, body.full_name, p.user.id)
        sent = True
    _audit(db, p, "company.admin_assigned", org, {"user": str(user.id)})
    db.commit()
    if sent:
        sent = _send_invite(user)
    return {"user_id": str(user.id), "email": user.email, "role": "company_admin", "invitation_sent": sent}


# ---- company admin: own security policy -----------------------------------------------
@router.get("/companies/me/policy")
def get_policy(p: Principal = Depends(require("policy.manage")), db: DbSession = Depends(get_db)):
    org = svc.get_org(db, p.org_id)
    return {**PolicyIn().model_dump(), **(org.security_policy or {}), "available_methods": list(SAFE_SCAN_METHODS)}


@router.put("/companies/me/policy")
def put_policy(body: PolicyIn, p: Principal = Depends(require("policy.manage")),
               db: DbSession = Depends(get_db)):
    org = svc.get_org(db, p.org_id)
    org.security_policy = body.model_dump()
    _audit(db, p, "company.policy_changed", org, body.model_dump())
    db.commit()
    return org.security_policy


# ---- platform overview ---------------------------------------------------------------
@router.get("/platform/overview")
def overview(p: Principal = Depends(require("company.view", "audit.view")),
             db: DbSession = Depends(get_db)):
    if not p.is_platform:
        raise HTTPException(403, "Platform administrators only")
    return svc.platform_overview(db)
