"""Registration, login, refresh rotation, logout, MFA, email verification, password reset."""
from __future__ import annotations

import logging
import uuid
from datetime import timedelta

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session as DbSession

from app.audit.logger import record
from app.authz.deps import Principal, client_ip, get_principal, role_names_of
from app.authz.permissions import DASHBOARD_ROUTES, DEFAULT_TENANT_CEILING, ROLE_LEVELS
from app.core import mailer, ratelimit
from app.core.runtime_config import load_config
from app.core.config import get_settings
from app.core.security import (
    DUMMY_HASH, as_utc, create_access_token, create_purpose_token, decode_token,
    decrypt_secret, encrypt_secret, generate_totp_secret, hash_password, hash_token,
    needs_rehash, new_refresh_token, password_fingerprint, totp_uri, utcnow,
    validate_password_policy, verify_password, verify_totp,
)
from app.db.session import get_db
from app.models.models import Organization, OrgStatus, Role, Session, User, UserRole

log = logging.getLogger(__name__)
router = APIRouter(prefix="/auth", tags=["auth"])
COOKIE = "bheeshma_refresh"
GENERIC_LOGIN_ERROR = "Invalid credentials, or the account is temporarily locked."


# ---- schemas -----------------------------------------------------------------
class RegisterIn(BaseModel):
    company_name: str = Field(min_length=2, max_length=200)
    full_name: str = Field(min_length=2, max_length=200)
    email: EmailStr
    password: str


class LoginIn(BaseModel):
    email: EmailStr
    password: str
    totp_code: str | None = None


class TokenIn(BaseModel):
    token: str


class ForgotIn(BaseModel):
    email: EmailStr


class ResetIn(BaseModel):
    token: str
    new_password: str


class CodeIn(BaseModel):
    code: str


class MfaDisableIn(BaseModel):
    password: str
    code: str


# ---- helpers -----------------------------------------------------------------
def me_payload(db: DbSession, user: User, permissions: list[str] | None = None) -> dict:
    roles = role_names_of(db, user.id)
    top = min(roles, key=lambda r: ROLE_LEVELS[r]) if roles else None
    return {
        "id": str(user.id), "email": user.email, "full_name": user.full_name,
        "organization_id": str(user.organization_id) if user.organization_id else None,
        "role": top, "dashboard": DASHBOARD_ROUTES.get(top, "/"),
        "mfa_enabled": user.mfa_enabled, "permissions": sorted(permissions or []),
    }


def _set_cookie(response: Response, raw: str) -> None:
    s = get_settings()
    response.set_cookie(
        COOKIE, raw, max_age=s.refresh_ttl_days * 86400, httponly=True, secure=s.cookie_secure,
        samesite=s.cookie_samesite, path="/api/v1/auth",
    )


def _issue_session(db: DbSession, user: User, request: Request, response: Response,
                   family: uuid.UUID | None = None) -> dict:
    s = get_settings()
    raw = new_refresh_token()
    sess = Session(
        user_id=user.id, organization_id=user.organization_id, refresh_token_hash=hash_token(raw),
        token_family=family or uuid.uuid4(), ip_address=client_ip(request),
        user_agent=(request.headers.get("user-agent") or "")[:400],
        device_label=(request.headers.get("user-agent") or "unknown")[:120],
        expires_at=utcnow() + timedelta(days=s.refresh_ttl_days),
    )
    db.add(sess)
    db.flush()
    _set_cookie(response, raw)
    return {
        "access_token": create_access_token(user.id, user.organization_id, sess.id),
        "token_type": "bearer",  # nosec B105 - OAuth token type label, not a secret
        "expires_in": s.access_ttl_minutes * 60,
    }


def _fail(db: DbSession, user: User, ip: str | None, reason: str) -> HTTPException:
    sec = load_config(db, "security")
    user.failed_login_count += 1
    if user.failed_login_count >= sec.max_failed_logins:
        user.locked_until = utcnow() + timedelta(minutes=sec.lockout_minutes)
        user.failed_login_count = 0
        record(db, "account.locked", actor_id=user.id, organization_id=user.organization_id,
               outcome="failure", ip=ip, detail={"minutes": sec.lockout_minutes})
    record(db, "login.failed", actor_id=user.id, organization_id=user.organization_id,
           outcome="failure", ip=ip, detail={"reason": reason})
    db.commit()
    return HTTPException(401, GENERIC_LOGIN_ERROR)


def _revoke_all(db: DbSession, user_id: uuid.UUID) -> None:
    db.execute(update(Session).where(Session.user_id == user_id, Session.revoked_at.is_(None))
               .values(revoked_at=utcnow()))


def _system_role(db: DbSession, name: str) -> Role:
    return db.scalar(select(Role).where(Role.name == name, Role.organization_id.is_(None)))


def _send_safely(to: str, subject: str, body: str) -> bool:
    try:
        mailer.send_email(to, subject, body)
        return True
    except Exception:  # SMTP outage must not leak or break the flow
        log.exception("email delivery failed")
        return False


# ---- registration and verification ----------------------------------------------
@router.post("/register", status_code=201)
def register(body: RegisterIn, request: Request, db: DbSession = Depends(get_db)):
    """A company registers itself. The organization stays `pending` until a Super
    Admin approves it; the registrant becomes its first Company Admin."""
    s = get_settings()
    ratelimit.enforce(request, db, "auth")
    if s.require_email_verification:
        mailer.ensure_configured()
    email = body.email.lower()
    problems = validate_password_policy(body.password, email, load_config(db, "security").password_min_length)
    if problems:
        raise HTTPException(422, "Password " + "; ".join(problems))
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(409, "An account with this email already exists")
    if db.scalar(select(Organization.id).where(Organization.name == body.company_name.strip())):
        raise HTTPException(409, "A company with this name is already registered")

    org = Organization(
        name=body.company_name.strip(), contact_email=email, status=OrgStatus.pending,
        permission_ceiling=list(DEFAULT_TENANT_CEILING),
    )
    db.add(org)
    db.flush()
    user = User(
        organization_id=org.id, email=email, full_name=body.full_name.strip(),
        password_hash=hash_password(body.password), password_changed_at=utcnow(),
        email_verified_at=None if s.require_email_verification else utcnow(),
    )
    db.add(user)
    db.flush()
    db.add(UserRole(user_id=user.id, role_id=_system_role(db, "company_admin").id,
                    organization_id=org.id, assigned_by=user.id))
    record(db, "company.registered", actor_id=user.id, organization_id=org.id,
           resource_type="organization", resource_id=str(org.id), ip=client_ip(request))
    db.commit()

    sent = None
    if s.require_email_verification:
        token = create_purpose_token("verify_email", user.id, 24 * 60)
        sent = _send_safely(email, "Verify your BHEESHMA account",
                            f"Verify your email: {s.app_base_url}/verify-email?token={token}")
    return {
        "message": "Registration received. Verify your email; a platform administrator must "
                   "approve your company before you can sign in.",
        "verification_email_sent": sent,
    }


@router.post("/verify-email")
def verify_email(body: TokenIn, db: DbSession = Depends(get_db)):
    try:
        claims = decode_token(body.token, "verify_email")
    except jwt.PyJWTError:
        raise HTTPException(400, "Invalid or expired verification token")
    user = db.get(User, uuid.UUID(claims["sub"]))
    if user is None:
        raise HTTPException(400, "Invalid or expired verification token")
    if user.email_verified_at is None:
        user.email_verified_at = utcnow()
        record(db, "email.verified", actor_id=user.id, organization_id=user.organization_id)
        db.commit()
    return {"message": "Email verified"}


# ---- login / refresh / logout -----------------------------------------------------
@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, db: DbSession = Depends(get_db)):
    s, ip, email = get_settings(), client_ip(request), body.email.lower()
    ratelimit.enforce(request, db, "auth")
    user = db.scalar(select(User).where(User.email == email))

    if user is None:
        verify_password(DUMMY_HASH, body.password)  # equalise timing
        record(db, "login.failed", outcome="failure", ip=ip,
               detail={"email": email, "reason": "unknown_user"})
        db.commit()
        raise HTTPException(401, GENERIC_LOGIN_ERROR)

    if user.locked_until and as_utc(user.locked_until) > utcnow():
        record(db, "login.blocked", actor_id=user.id, organization_id=user.organization_id,
               outcome="failure", ip=ip, detail={"reason": "locked"})
        db.commit()
        raise HTTPException(401, GENERIC_LOGIN_ERROR)  # no password oracle during lockout

    if not verify_password(user.password_hash, body.password):
        raise _fail(db, user, ip, "bad_password")

    if not user.is_active:
        raise HTTPException(403, "This account is deactivated")
    if s.require_email_verification and user.email_verified_at is None:
        raise HTTPException(403, "Email address is not verified")
    mfa_setup_required = False
    if user.organization_id is not None:
        org = db.get(Organization, user.organization_id)
        if org is None or org.status != OrgStatus.active:
            raise HTTPException(403, f"Your organization is {org.status.value if org else 'unavailable'}")
        mfa_setup_required = bool((org.security_policy or {}).get("require_mfa")) and not user.mfa_enabled

    if user.mfa_enabled:
        if not body.totp_code:
            raise HTTPException(401, "mfa_required")
        if not verify_totp(decrypt_secret(user.mfa_secret_enc), body.totp_code):
            raise _fail(db, user, ip, "bad_totp")

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    user.failed_login_count, user.locked_until, user.last_login_at = 0, None, utcnow()
    tokens = _issue_session(db, user, request, response)
    record(db, "login.success", actor_id=user.id, organization_id=user.organization_id, ip=ip)
    db.commit()
    return {**tokens, "user": me_payload(db, user), "mfa_setup_required": mfa_setup_required}


def _same_origin_only(request: Request) -> None:
    """Cookie-authenticated endpoints must not be drivable from another site. With SameSite=Strict the browser guarantees that;
    with Lax/None (frontend on a different site) require the Origin header to be an allowed frontend origin instead."""
    s = get_settings()
    if s.cookie_samesite == "strict":
        return
    origin = request.headers.get("origin")
    if origin is not None and origin not in s.cors_origins:
        raise HTTPException(403, "Origin not allowed")
    if origin is None and s.cookie_samesite == "none":
        raise HTTPException(403, "Origin header required")


@router.post("/refresh")
def refresh(request: Request, response: Response, db: DbSession = Depends(get_db)):
    _same_origin_only(request)
    raw = request.cookies.get(COOKIE)
    if not raw:
        raise HTTPException(401, "No refresh token")
    sess = db.scalar(select(Session).where(Session.refresh_token_hash == hash_token(raw)))
    if sess is None:
        raise HTTPException(401, "Invalid refresh token")
    now = utcnow()
    if sess.revoked_at is not None:
        # A rotated/revoked token was presented again: assume theft, kill the family.
        db.execute(update(Session).where(Session.token_family == sess.token_family,
                                         Session.revoked_at.is_(None)).values(revoked_at=now))
        record(db, "session.reuse_detected", actor_id=sess.user_id,
               organization_id=sess.organization_id, outcome="failure", ip=client_ip(request))
        db.commit()
        raise HTTPException(401, "Refresh token reuse detected; please sign in again")
    if as_utc(sess.expires_at) <= now:
        raise HTTPException(401, "Refresh token expired")
    user = db.get(User, sess.user_id)
    if user is None or not user.is_active:
        raise HTTPException(401, "Account is not active")
    if user.organization_id is not None:
        org = db.get(Organization, user.organization_id)
        if org is None or org.status != OrgStatus.active:
            raise HTTPException(403, "Your organization is not active")
    sess.revoked_at = now
    tokens = _issue_session(db, user, request, response, family=sess.token_family)
    db.commit()
    return tokens


@router.post("/logout")
def logout(request: Request, response: Response, p: Principal = Depends(get_principal),
           db: DbSession = Depends(get_db)):
    _same_origin_only(request)
    sess = db.get(Session, p.session_id)
    if sess and sess.revoked_at is None:
        sess.revoked_at = utcnow()
    record(db, "logout", actor_id=p.user.id, organization_id=p.org_id, ip=p.ip)
    db.commit()
    response.delete_cookie(COOKIE, path="/api/v1/auth", secure=get_settings().cookie_secure, httponly=True, samesite=get_settings().cookie_samesite)
    return {"message": "Signed out"}


@router.get("/me")
def me(p: Principal = Depends(get_principal), db: DbSession = Depends(get_db)):
    return me_payload(db, p.user, list(p.permissions))


# ---- sessions and devices -----------------------------------------------------------
@router.get("/sessions")
def list_sessions(p: Principal = Depends(get_principal), db: DbSession = Depends(get_db)):
    rows = db.scalars(select(Session).where(
        Session.user_id == p.user.id, Session.revoked_at.is_(None), Session.expires_at > utcnow(),
    ).order_by(Session.created_at.desc()))
    return [{"id": str(r.id), "device": r.device_label, "ip": r.ip_address,
             "created_at": r.created_at, "current": r.id == p.session_id} for r in rows]


@router.delete("/sessions/{session_id}")
def revoke_session(session_id: uuid.UUID, p: Principal = Depends(get_principal),
                   db: DbSession = Depends(get_db)):
    sess = db.get(Session, session_id)
    if sess is None or sess.user_id != p.user.id:  # only your own sessions; no existence leak
        raise HTTPException(404, "Session not found")
    if sess.revoked_at is None:
        sess.revoked_at = utcnow()
        record(db, "session.revoked", actor_id=p.user.id, organization_id=p.org_id, ip=p.ip)
        db.commit()
    return {"message": "Session revoked"}


# ---- password reset -----------------------------------------------------------------
@router.post("/forgot-password", status_code=202)
def forgot_password(body: ForgotIn, request: Request, db: DbSession = Depends(get_db)):
    ratelimit.enforce(request, db, "auth")
    mailer.ensure_configured()
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    if user is not None and user.is_active:
        token = create_purpose_token("reset", user.id, 30, {"fp": password_fingerprint(user.password_hash)})
        _send_safely(user.email, "Reset your BHEESHMA password",
                     f"Reset your password: {get_settings().app_base_url}/reset-password?token={token}")
        record(db, "password.reset_requested", actor_id=user.id,
               organization_id=user.organization_id, ip=client_ip(request))
        db.commit()
    return {"message": "If that account exists, a reset link has been sent."}


@router.post("/reset-password")
def reset_password(body: ResetIn, request: Request, db: DbSession = Depends(get_db)):
    try:
        claims = decode_token(body.token, "reset")
    except jwt.PyJWTError:
        raise HTTPException(400, "Invalid or expired reset token")
    user = db.get(User, uuid.UUID(claims["sub"]))
    if user is None or claims.get("fp") != password_fingerprint(user.password_hash):
        raise HTTPException(400, "Invalid or expired reset token")  # single use
    problems = validate_password_policy(body.new_password, user.email,
                                        load_config(db, "security").password_min_length)
    if problems:
        raise HTTPException(422, "Password " + "; ".join(problems))
    user.password_hash = hash_password(body.new_password)
    user.password_changed_at = utcnow()
    user.failed_login_count, user.locked_until = 0, None
    if user.email_verified_at is None:  # the link was delivered to their mailbox
        user.email_verified_at = utcnow()
    _revoke_all(db, user.id)
    record(db, "password.reset", actor_id=user.id, organization_id=user.organization_id,
           ip=client_ip(request))
    db.commit()
    return {"message": "Password updated. Please sign in."}


# ---- MFA ----------------------------------------------------------------------------
@router.post("/mfa/setup")
def mfa_setup(p: Principal = Depends(get_principal), db: DbSession = Depends(get_db)):
    if p.user.mfa_enabled:
        raise HTTPException(409, "MFA is already enabled")
    secret = generate_totp_secret()
    p.user.mfa_secret_enc = encrypt_secret(secret)
    db.commit()
    return {"secret": secret, "otpauth_uri": totp_uri(secret, p.user.email)}


@router.post("/mfa/enable")
def mfa_enable(body: CodeIn, p: Principal = Depends(get_principal), db: DbSession = Depends(get_db)):
    if not p.user.mfa_secret_enc:
        raise HTTPException(409, "Start MFA setup first")
    if not verify_totp(decrypt_secret(p.user.mfa_secret_enc), body.code):
        raise HTTPException(400, "Invalid code")
    p.user.mfa_enabled = True
    record(db, "mfa.enabled", actor_id=p.user.id, organization_id=p.org_id, ip=p.ip)
    db.commit()
    return {"message": "MFA enabled"}


@router.post("/mfa/disable")
def mfa_disable(body: MfaDisableIn, p: Principal = Depends(get_principal),
                db: DbSession = Depends(get_db)):
    u = p.user
    if not u.mfa_enabled:
        raise HTTPException(409, "MFA is not enabled")
    if not verify_password(u.password_hash, body.password) or not verify_totp(
        decrypt_secret(u.mfa_secret_enc), body.code
    ):
        raise HTTPException(400, "Invalid password or code")
    u.mfa_enabled, u.mfa_secret_enc = False, None
    record(db, "mfa.disabled", actor_id=u.id, organization_id=p.org_id, ip=p.ip)
    db.commit()
    return {"message": "MFA disabled"}
