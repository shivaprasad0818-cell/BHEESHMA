"""User management with tenant scoping and privilege-escalation guards.

Rules enforced here (not in the frontend):
- A user outside the caller's organization is reported as 404, never 403.
- Callers can only manage users strictly below their own role level
  (Super Admin excepted) and never themselves.
- Role changes go through can_assign(): outranking + organization ceiling.
- The last active Company Admin of an organization cannot be removed.
"""
from __future__ import annotations

import secrets
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.audit.logger import record
from app.authz.deps import Principal, require, role_names_of
from app.authz.permissions import ROLE_LEVELS, can_assign
from app.companies.service import enforce_limit
from app.core import mailer
from app.core.config import get_settings
from app.core.security import (
    as_utc, create_purpose_token, hash_password, password_fingerprint, utcnow,
)
from app.db.session import get_db
from app.models.models import AuditLog, Organization, Role, Session, User, UserRole

router = APIRouter(prefix="/users", tags=["users"])


class UserCreate(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=200)
    role: str
    organization_id: uuid.UUID | None = None  # Super Admin only; ignored/forbidden otherwise


class UserUpdate(BaseModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=200)
    is_active: bool | None = None


class RoleChange(BaseModel):
    role: str


def _out(db: DbSession, u: User) -> dict:
    roles = role_names_of(db, u.id)
    return {
        "id": str(u.id), "email": u.email, "full_name": u.full_name,
        "organization_id": str(u.organization_id) if u.organization_id else None,
        "role": min(roles, key=lambda r: ROLE_LEVELS[r]) if roles else None,
        "is_active": u.is_active, "mfa_enabled": u.mfa_enabled,
        "locked": bool(u.locked_until and as_utc(u.locked_until) > utcnow()),
        "email_verified": u.email_verified_at is not None, "last_login_at": u.last_login_at,
    }


def _scoped_user(db: DbSession, p: Principal, user_id: uuid.UUID) -> User:
    u = db.get(User, user_id)
    if u is None or (not p.is_platform and u.organization_id != p.org_id):
        raise HTTPException(404, "User not found")
    return u


def _ceiling(db: DbSession, p: Principal, org_id: uuid.UUID | None) -> set[str]:
    if p.is_platform:
        return set()  # Super Admin is not bounded by an org ceiling
    org = db.get(Organization, org_id)
    return set(org.permission_ceiling or [])


def _guard_manageable(db: DbSession, p: Principal, target: User) -> None:
    """Caller must strictly outrank the target and may not act on themselves."""
    if target.id == p.user.id:
        raise HTTPException(403, "You cannot modify your own account here")
    if p.is_platform:
        return
    roles = role_names_of(db, target.id)
    target_level = min((ROLE_LEVELS[r] for r in roles), default=99)
    if target_level <= p.level:
        raise HTTPException(403, "You cannot manage a user at or above your own role level")


def _guard_last_admin(db: DbSession, target: User) -> None:
    if target.organization_id is None or "company_admin" not in role_names_of(db, target.id):
        return
    remaining = db.scalar(
        select(func.count()).select_from(User)
        .join(UserRole, UserRole.user_id == User.id).join(Role, Role.id == UserRole.role_id)
        .where(User.organization_id == target.organization_id, User.is_active.is_(True),
               Role.name == "company_admin", User.id != target.id)
    )
    if not remaining:
        raise HTTPException(409, "An organization must keep at least one active Company Admin")


def _set_role(db: DbSession, user: User, role_name: str, assigned_by: uuid.UUID) -> None:
    for ur in db.scalars(select(UserRole).where(UserRole.user_id == user.id)):
        db.delete(ur)
    db.flush()
    role = db.scalar(select(Role).where(Role.name == role_name, Role.organization_id.is_(None)))
    db.add(UserRole(user_id=user.id, role_id=role.id, organization_id=user.organization_id,
                    assigned_by=assigned_by))


def _invite_link(user: User) -> str:
    token = create_purpose_token("reset", user.id, 60 * 24 * 3,
                                 {"fp": password_fingerprint(user.password_hash)})
    return f"{get_settings().app_base_url}/reset-password?token={token}"


# ---- endpoints -------------------------------------------------------------------
@router.get("")
def list_users(
    organization_id: uuid.UUID | None = None, q: str | None = Query(None, max_length=100),
    role: str | None = None, is_active: bool | None = None, locked: bool | None = None,
    limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
    p: Principal = Depends(require("user.view")), db: DbSession = Depends(get_db),
):
    stmt = select(User).order_by(User.created_at)
    if p.is_platform:
        if organization_id:
            stmt = stmt.where(User.organization_id == organization_id)
    else:
        stmt = stmt.where(User.organization_id == p.org_id)  # never taken from request input
    if q:
        needle = q.lower()
        stmt = stmt.where(func.lower(User.email).contains(needle, autoescape=True)
                          | func.lower(User.full_name).contains(needle, autoescape=True))
    if role:
        stmt = stmt.where(User.id.in_(
            select(UserRole.user_id).join(Role, Role.id == UserRole.role_id).where(Role.name == role)))
    if is_active is not None:
        stmt = stmt.where(User.is_active.is_(is_active))
    if locked is not None:
        now = utcnow()
        stmt = stmt.where((User.locked_until.is_not(None) & (User.locked_until > now)) if locked
                          else (User.locked_until.is_(None) | (User.locked_until <= now)))
    return [_out(db, u) for u in db.scalars(stmt.limit(limit).offset(offset))]


@router.get("/{user_id}")
def get_user(user_id: uuid.UUID, p: Principal = Depends(require("user.view")),
             db: DbSession = Depends(get_db)):
    return _out(db, _scoped_user(db, p, user_id))


@router.post("", status_code=201)
def create_user(body: UserCreate, p: Principal = Depends(require("user.create")),
                db: DbSession = Depends(get_db)):
    mailer.ensure_configured()  # invitations need email; fail before changing anything
    if p.is_platform:
        if body.organization_id is None:
            raise HTTPException(422, "organization_id is required")
        org_id = body.organization_id
        if db.get(Organization, org_id) is None:
            raise HTTPException(404, "Organization not found")
    else:
        if body.organization_id not in (None, p.org_id):
            raise HTTPException(403, "You can only create users in your own organization")
        org_id = p.org_id
    if body.role not in ROLE_LEVELS:
        raise HTTPException(422, "Unknown role")
    if not can_assign(p.top_role, body.role, _ceiling(db, p, org_id)):
        record(db, "role.assign_denied", actor_id=p.user.id, organization_id=p.org_id,
               outcome="denied", ip=p.ip, detail={"role": body.role, "context": "create_user"})
        db.commit()
        raise HTTPException(403, "You are not allowed to assign that role")
    email = body.email.lower()
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(409, "An account with this email already exists")
    enforce_limit(db, org_id, "users")

    user = User(organization_id=org_id, email=email, full_name=body.full_name.strip(),
                password_hash=hash_password(secrets.token_urlsafe(32)))  # unusable until invite accepted
    db.add(user)
    db.flush()
    _set_role(db, user, body.role, p.user.id)
    record(db, "user.created", actor_id=p.user.id, organization_id=org_id, resource_type="user",
           resource_id=str(user.id), ip=p.ip, detail={"role": body.role})
    db.commit()
    sent = True
    try:
        mailer.send_email(email, "You have been invited to BHEESHMA",
                          f"Set your password to activate your account: {_invite_link(user)}")
    except Exception:
        sent = False
    return {**_out(db, user), "invitation_sent": sent}


@router.patch("/{user_id}")
def update_user(user_id: uuid.UUID, body: UserUpdate, p: Principal = Depends(require("user.update")),
                db: DbSession = Depends(get_db)):
    target = _scoped_user(db, p, user_id)
    _guard_manageable(db, p, target)
    changes = {}
    if body.full_name is not None:
        target.full_name = body.full_name.strip()
        changes["full_name"] = True
    if body.is_active is not None and body.is_active != target.is_active:
        if not body.is_active:
            _guard_last_admin(db, target)
            for s in db.scalars(select(Session).where(Session.user_id == target.id,
                                                      Session.revoked_at.is_(None))):
                s.revoked_at = utcnow()
        target.is_active = body.is_active
        changes["is_active"] = body.is_active
    record(db, "user.updated", actor_id=p.user.id, organization_id=target.organization_id,
           resource_type="user", resource_id=str(target.id), ip=p.ip, detail=changes)
    db.commit()
    return _out(db, target)


@router.put("/{user_id}/role")
def change_role(user_id: uuid.UUID, body: RoleChange,
                p: Principal = Depends(require("user.assign_role")), db: DbSession = Depends(get_db)):
    target = _scoped_user(db, p, user_id)
    _guard_manageable(db, p, target)
    if body.role not in ROLE_LEVELS:
        raise HTTPException(422, "Unknown role")
    if not can_assign(p.top_role, body.role, _ceiling(db, p, target.organization_id)):
        record(db, "role.assign_denied", actor_id=p.user.id, organization_id=p.org_id,
               outcome="denied", ip=p.ip,
               detail={"target_user": str(target.id), "role": body.role})
        db.commit()
        raise HTTPException(403, "You are not allowed to assign that role")
    old = role_names_of(db, target.id)
    if body.role != "company_admin":
        _guard_last_admin(db, target)
    _set_role(db, target, body.role, p.user.id)
    record(db, "role.changed", actor_id=p.user.id, organization_id=target.organization_id,
           resource_type="user", resource_id=str(target.id), ip=p.ip,
           detail={"from": old, "to": body.role})
    db.commit()
    return _out(db, target)


@router.post("/{user_id}/reset-password", status_code=202)
def admin_reset_password(user_id: uuid.UUID, p: Principal = Depends(require("user.update")),
                         db: DbSession = Depends(get_db)):
    mailer.ensure_configured()
    target = _scoped_user(db, p, user_id)
    _guard_manageable(db, p, target)
    record(db, "password.reset_issued", actor_id=p.user.id, organization_id=target.organization_id,
           resource_type="user", resource_id=str(target.id), ip=p.ip)
    db.commit()
    # The link goes to the user's mailbox only; the administrator never sees it.
    mailer.send_email(target.email, "Reset your BHEESHMA password",
                      f"An administrator requested a reset: {_invite_link(target)}")
    return {"message": "Password reset email sent"}


@router.get("/{user_id}/login-history")
def login_history(user_id: uuid.UUID, limit: int = Query(50, ge=1, le=200),
                  p: Principal = Depends(require("user.view")), db: DbSession = Depends(get_db)):
    target = _scoped_user(db, p, user_id)
    rows = db.scalars(
        select(AuditLog).where(
            AuditLog.actor_id == target.id,
            AuditLog.action.in_(["login.success", "login.failed", "login.blocked", "logout"]),
        ).order_by(AuditLog.id.desc()).limit(limit)
    )
    return [{"at": r.created_at, "action": r.action, "outcome": r.outcome,
             "ip": r.ip_address} for r in rows]


@router.post("/{user_id}/unlock")
def unlock_user(user_id: uuid.UUID, p: Principal = Depends(require("user.update")),
                db: DbSession = Depends(get_db)):
    target = _scoped_user(db, p, user_id)
    _guard_manageable(db, p, target)
    target.locked_until, target.failed_login_count = None, 0
    record(db, "account.unlocked", actor_id=p.user.id, organization_id=target.organization_id,
           resource_type="user", resource_id=str(target.id), ip=p.ip)
    db.commit()
    return _out(db, target)


@router.post("/{user_id}/revoke-sessions")
def revoke_sessions(user_id: uuid.UUID, p: Principal = Depends(require("user.update")),
                    db: DbSession = Depends(get_db)):
    """Sign the user out everywhere. Their access tokens stop working immediately."""
    target = _scoped_user(db, p, user_id)
    _guard_manageable(db, p, target)
    n = 0
    for sess in db.scalars(select(Session).where(Session.user_id == target.id, Session.revoked_at.is_(None))):
        sess.revoked_at = utcnow()
        n += 1
    record(db, "sessions.revoked_by_admin", actor_id=p.user.id, organization_id=target.organization_id,
           resource_type="user", resource_id=str(target.id), ip=p.ip, detail={"count": n})
    db.commit()
    return {"revoked": n}


@router.get("/{user_id}/sessions")
def user_sessions(user_id: uuid.UUID, p: Principal = Depends(require("user.view")),
                  db: DbSession = Depends(get_db)):
    target = _scoped_user(db, p, user_id)
    rows = db.scalars(select(Session).where(
        Session.user_id == target.id, Session.revoked_at.is_(None), Session.expires_at > utcnow()
    ).order_by(Session.created_at.desc()))
    return [{"id": str(r.id), "device": r.device_label, "ip": r.ip_address, "created_at": r.created_at,
             "expires_at": r.expires_at} for r in rows]
