"""Authentication context and permission enforcement (deny by default).

Every protected route depends on require("<permission>"); a route with no
declared permission is simply not reachable by a logged-in user's role.
Permissions are loaded live from the database on each request, so a role
change or an org-ceiling change takes effect immediately.
"""
from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass

import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.audit.logger import record
from app.authz.permissions import PLATFORM_ONLY, ROLE_LEVELS
from app.core.security import as_utc, decode_token, utcnow
from app.db.session import get_db, set_tenant_context
from app.models.models import (
    Organization, OrgStatus, Permission, Role, RolePermission, Session, User, UserRole,
)

_bearer = HTTPBearer(auto_error=False)


def client_ip(request: Request) -> str | None:
    """The peer address if it is a real IP (a unix-socket peer or a test client has none). Behind a reverse proxy run uvicorn with
    --proxy-headers and --forwarded-allow-ips set to the proxy so this is the real client, not the proxy."""
    host = request.client.host if request.client else None
    try:
        return str(ipaddress.ip_address(host)) if host else None
    except ValueError:
        return None


@dataclass
class Principal:
    user: User
    org: Organization | None
    session_id: uuid.UUID
    roles: list[str]
    permissions: frozenset[str]
    ip: str | None

    @property
    def org_id(self) -> uuid.UUID | None:
        return self.user.organization_id

    @property
    def is_platform(self) -> bool:
        return self.user.organization_id is None

    @property
    def top_role(self) -> str:
        return min(self.roles, key=lambda r: ROLE_LEVELS[r]) if self.roles else "viewer"

    @property
    def level(self) -> int:
        return ROLE_LEVELS[self.top_role] if self.roles else 99


def role_names_of(db: DbSession, user_id: uuid.UUID) -> list[str]:
    return list(db.scalars(
        select(Role.name).join(UserRole, UserRole.role_id == Role.id).where(UserRole.user_id == user_id)
    ))


def _unauthorized(msg: str = "Authentication required") -> HTTPException:
    return HTTPException(401, msg, headers={"WWW-Authenticate": "Bearer"})


def get_principal(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: DbSession = Depends(get_db),
) -> Principal:
    if creds is None:
        raise _unauthorized()
    try:
        claims = decode_token(creds.credentials, "access")
        session_id, user_id = uuid.UUID(claims["sid"]), uuid.UUID(claims["sub"])
    except (jwt.PyJWTError, KeyError, ValueError):
        raise _unauthorized("Invalid or expired token")

    session = db.get(Session, session_id)
    if (
        session is None or session.user_id != user_id or session.revoked_at is not None
        or as_utc(session.expires_at) <= utcnow()
    ):
        raise _unauthorized("Session is no longer valid")
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise _unauthorized("Account is not active")

    org = None
    if user.organization_id is not None:
        org = db.get(Organization, user.organization_id)
        if org is None or org.status != OrgStatus.active:
            raise HTTPException(403, "Your organization is not active")

    set_tenant_context(db, user.organization_id, user.organization_id is None)

    roles = role_names_of(db, user.id)
    perms = set(db.scalars(
        select(Permission.code)
        .join(RolePermission, RolePermission.permission_id == Permission.id)
        .join(UserRole, UserRole.role_id == RolePermission.role_id)
        .where(UserRole.user_id == user.id)
    ))
    if org is not None:
        # Tenant users: never platform-only permissions, never beyond the ceiling.
        perms = (perms - PLATFORM_ONLY) & set(org.permission_ceiling or [])
    return Principal(user, org, session_id, roles, frozenset(perms), client_ip(request))


def require(*needed: str):
    """Dependency factory: all listed permissions are required."""
    def dependency(
        principal: Principal = Depends(get_principal), db: DbSession = Depends(get_db),
    ) -> Principal:
        missing = [p for p in needed if p not in principal.permissions]
        if missing:
            record(
                db, "authz.denied", actor_id=principal.user.id, organization_id=principal.org_id,
                outcome="denied", ip=principal.ip, detail={"required": list(needed)},
            )
            db.commit()
            raise HTTPException(403, "You do not have permission to perform this action")
        return principal
    return dependency


def require_any(*needed: str):
    """Dependency factory: at least one of the listed permissions is required."""
    def dependency(
        principal: Principal = Depends(get_principal), db: DbSession = Depends(get_db),
    ) -> Principal:
        if not any(p in principal.permissions for p in needed):
            record(
                db, "authz.denied", actor_id=principal.user.id, organization_id=principal.org_id,
                outcome="denied", ip=principal.ip, detail={"required_any": list(needed)},
            )
            db.commit()
            raise HTTPException(403, "You do not have permission to perform this action")
        return principal
    return dependency
