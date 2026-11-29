"""Assets, ownership verification and scan authorizations.

A scan can only ever run against an asset whose ownership is verified, inside a
scan authorization that a *different* person approved, within its time window,
using methods the company's policy allows. Every query is filtered by the
caller's organization_id; other companies' rows answer 404.
"""
from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.assets import verification as ver
from app.assets.service import MAX_WINDOW, effective_status
from app.audit.logger import record
from app.authz.deps import Principal, require, require_any
from app.companies import service as svc
from app.companies.router import PolicyIn
from app.core import targets
from app.core.scan_policy import MAX_REQUESTS_PER_SECOND, SAFE_SCAN_METHODS
from app.core.security import as_utc, utcnow
from app.db.session import get_db
from app.models.models import Asset, AssetType, AuthzStatus, ScanAuthorization, ScanStatus, User

router = APIRouter(tags=["assets"])
VERIFY_METHODS = ("dns_txt", "http_file")


def _tenant(p: Principal) -> uuid.UUID:
    if p.is_platform:
        raise HTTPException(404, "Platform accounts do not belong to a company")
    return p.org_id


def _audit(db, p, action, resource_type, rid, detail=None, outcome="success"):
    record(db, action, actor_id=p.user.id, organization_id=p.org_id, resource_type=resource_type,
           resource_id=str(rid), ip=p.ip, outcome=outcome, detail=detail or {})


def _asset(db: DbSession, p: Principal, asset_id: uuid.UUID) -> Asset:
    a = db.get(Asset, asset_id)
    if a is None or a.organization_id != _tenant(p):
        raise HTTPException(404, "Asset not found")
    return a


def _policy(db: DbSession, org_id) -> PolicyIn:
    org = svc.get_org(db, org_id)
    return PolicyIn(**(org.security_policy or {}))


def _asset_out(a: Asset) -> dict:
    proof = a.ownership_proof or {}
    host = targets.target_host(a.asset_type.value, a.target)
    out = {
        "id": str(a.id), "name": a.name, "asset_type": a.asset_type.value, "target": a.target,
        "business_owner": a.business_owner, "environment": a.environment, "criticality": a.criticality,
        "authorization_status": a.authorization_status.value, "last_scan_at": a.last_scan_at,
        "retired": a.retired_at is not None, "created_at": a.created_at,
        "verification_methods": list(VERIFY_METHODS) if host else [],
        "verification": {"method": proof.get("method"), "requested_at": proof.get("requested_at"),
                         "verified_at": proof.get("verified_at"), "document_ref": proof.get("document_ref")} if proof else None,
    }
    if a.authorization_status == AuthzStatus.pending and proof.get("method") in VERIFY_METHODS:
        out["verification"]["instructions"] = ver.instructions(proof["method"], host, proof["token"])
    return out


# ---- assets ----------------------------------------------------------------------------
class AssetIn(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    asset_type: AssetType
    target: str = Field(min_length=3, max_length=500)
    business_owner: str | None = Field(default=None, max_length=200)
    environment: str = Field(default="production", pattern="^(production|staging|development|testing)$")
    criticality: int = Field(default=3, ge=1, le=5)


class AssetPatch(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    business_owner: str | None = Field(default=None, max_length=200)
    environment: str | None = Field(default=None, pattern="^(production|staging|development|testing)$")
    criticality: int | None = Field(default=None, ge=1, le=5)
    # target and asset_type are deliberately not editable: they are what ownership was proven for.


@router.get("/assets")
def list_assets(q: str | None = None, asset_type: AssetType | None = None, verification: AuthzStatus | None = None,
                include_retired: bool = False, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                p: Principal = Depends(require("asset.view")), db: DbSession = Depends(get_db)):
    org = _tenant(p)
    stmt = select(Asset).where(Asset.organization_id == org)
    if not include_retired:
        stmt = stmt.where(Asset.retired_at.is_(None))
    if asset_type:
        stmt = stmt.where(Asset.asset_type == asset_type)
    if verification:
        stmt = stmt.where(Asset.authorization_status == verification)
    if q:
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(Asset.name.ilike(like) | Asset.target.ilike(like))
    rows = db.scalars(stmt.order_by(Asset.created_at.desc()).limit(limit).offset(offset))
    return [_asset_out(a) for a in rows]


@router.post("/assets", status_code=201)
def create_asset(body: AssetIn, p: Principal = Depends(require("asset.create")), db: DbSession = Depends(get_db)):
    org = _tenant(p)
    try:
        target = targets.normalize_target(body.asset_type.value, body.target)
    except targets.TargetError as e:
        raise HTTPException(422, str(e)) from None
    existing = db.scalar(select(Asset).where(Asset.organization_id == org, Asset.target == target))
    if existing is not None:
        raise HTTPException(409, "This target is already registered" + (" (retired; restore it instead)" if existing.retired_at else ""))
    svc.enforce_limit(db, org, "assets")
    a = Asset(organization_id=org, name=body.name.strip(), asset_type=body.asset_type, target=target,
              business_owner=body.business_owner, environment=body.environment, criticality=body.criticality)
    db.add(a)
    db.flush()
    _audit(db, p, "asset.created", "asset", a.id, {"target": target, "type": body.asset_type.value})
    db.commit()
    return _asset_out(a)


@router.get("/assets/{asset_id}")
def get_asset(asset_id: uuid.UUID, p: Principal = Depends(require("asset.view")), db: DbSession = Depends(get_db)):
    return _asset_out(_asset(db, p, asset_id))


@router.patch("/assets/{asset_id}")
def update_asset(asset_id: uuid.UUID, body: AssetPatch, p: Principal = Depends(require("asset.update")),
                 db: DbSession = Depends(get_db)):
    a = _asset(db, p, asset_id)
    changes = body.model_dump(exclude_unset=True)
    for k, v in changes.items():
        setattr(a, k, v)
    _audit(db, p, "asset.updated", "asset", a.id, {"fields": sorted(changes)})
    db.commit()
    return _asset_out(a)


def _cancel_authorizations(db: DbSession, asset: Asset, why: str) -> int:
    n = 0
    for az in db.scalars(select(ScanAuthorization).where(
            ScanAuthorization.asset_id == asset.id,
            ScanAuthorization.status.in_([ScanStatus.requested, ScanStatus.approved]))):
        az.status, az.decision_note = ScanStatus.cancelled, why
        n += 1
    return n


@router.post("/assets/{asset_id}/retire")
def retire_asset(asset_id: uuid.UUID, p: Principal = Depends(require("asset.update")), db: DbSession = Depends(get_db)):
    a = _asset(db, p, asset_id)
    if a.retired_at is not None:
        raise HTTPException(409, "Asset is already retired")
    a.retired_at = utcnow()
    n = _cancel_authorizations(db, a, "Asset retired")
    _audit(db, p, "asset.retired", "asset", a.id, {"authorizations_cancelled": n})
    db.commit()
    return _asset_out(a)


@router.post("/assets/{asset_id}/restore")
def restore_asset(asset_id: uuid.UUID, p: Principal = Depends(require("asset.update")), db: DbSession = Depends(get_db)):
    a = _asset(db, p, asset_id)
    if a.retired_at is None:
        raise HTTPException(409, "Asset is not retired")
    svc.enforce_limit(db, a.organization_id, "assets")
    a.retired_at, a.authorization_status, a.ownership_proof = None, AuthzStatus.unverified, None  # must be proven again
    _audit(db, p, "asset.restored", "asset", a.id)
    db.commit()
    return _asset_out(a)


# ---- ownership verification --------------------------------------------------------------
class VerifyStart(BaseModel):
    method: str = Field(pattern="^(dns_txt|http_file)$")


class ManualAttest(BaseModel):
    document_ref: str = Field(min_length=3, max_length=300)
    statement: str = Field(min_length=10, max_length=2000)


def _live_asset(db, p, asset_id) -> Asset:
    a = _asset(db, p, asset_id)
    if a.retired_at is not None:
        raise HTTPException(409, "Asset is retired")
    return a


@router.post("/assets/{asset_id}/verification")
def start_verification(asset_id: uuid.UUID, body: VerifyStart, p: Principal = Depends(require("asset.update")),
                       db: DbSession = Depends(get_db)):
    a = _live_asset(db, p, asset_id)
    if targets.target_host(a.asset_type.value, a.target) is None:
        raise HTTPException(422, "This asset has no public host name; use manual attestation")
    a.authorization_status = AuthzStatus.pending
    a.ownership_proof = {"method": body.method, "token": secrets.token_urlsafe(24), "requested_at": utcnow().isoformat(),
                         "requested_by": str(p.user.id)}
    _audit(db, p, "asset.verification_started", "asset", a.id, {"method": body.method})
    db.commit()
    return _asset_out(a)


@router.post("/assets/{asset_id}/verification/check")
def check_verification(asset_id: uuid.UUID, p: Principal = Depends(require("asset.update")), db: DbSession = Depends(get_db)):
    a = _live_asset(db, p, asset_id)
    proof = a.ownership_proof or {}
    if a.authorization_status != AuthzStatus.pending or proof.get("method") not in VERIFY_METHODS:
        raise HTTPException(409, "Start verification first")
    host = targets.target_host(a.asset_type.value, a.target)
    try:
        (ver.check_dns_txt if proof["method"] == "dns_txt" else ver.check_http_file)(host, proof["token"])
    except ver.VerificationError as e:
        _audit(db, p, "asset.verification_failed", "asset", a.id, {"method": proof["method"], "reason": str(e)}, outcome="failure")
        db.commit()
        raise HTTPException(422, str(e)) from None
    a.authorization_status = AuthzStatus.verified
    a.ownership_proof = {**proof, "verified_at": utcnow().isoformat(), "verified_by": str(p.user.id)}
    a.ownership_proof.pop("token", None)
    _audit(db, p, "asset.verified", "asset", a.id, {"method": proof["method"]})
    db.commit()
    return _asset_out(a)


@router.post("/assets/{asset_id}/verification/manual")
def attest_manually(asset_id: uuid.UUID, body: ManualAttest,
                    p: Principal = Depends(require("asset.update", "scan.approve")), db: DbSession = Depends(get_db)):
    """For networks and addresses that cannot publish a DNS record: an approver attests ownership against a document."""
    a = _live_asset(db, p, asset_id)
    a.authorization_status = AuthzStatus.verified
    a.ownership_proof = {"method": "manual", "document_ref": body.document_ref, "statement": body.statement,
                         "verified_at": utcnow().isoformat(), "verified_by": str(p.user.id)}
    _audit(db, p, "asset.verified", "asset", a.id, {"method": "manual", "document_ref": body.document_ref})
    db.commit()
    return _asset_out(a)


@router.post("/assets/{asset_id}/verification/revoke")
def revoke_verification(asset_id: uuid.UUID, p: Principal = Depends(require("asset.update", "scan.approve")),
                        db: DbSession = Depends(get_db)):
    a = _asset(db, p, asset_id)
    a.authorization_status = AuthzStatus.revoked
    a.ownership_proof = None
    n = _cancel_authorizations(db, a, "Ownership verification revoked")
    _audit(db, p, "asset.verification_revoked", "asset", a.id, {"authorizations_cancelled": n})
    db.commit()
    return _asset_out(a)


# ---- scan authorizations -------------------------------------------------------------------
class AuthzIn(BaseModel):
    asset_id: uuid.UUID
    authorized_ranges: list[str] = Field(min_length=1, max_length=50)
    allowed_methods: list[str] = Field(min_length=1)
    window_start: datetime
    window_end: datetime
    max_requests_per_second: int = Field(default=5, ge=1, le=MAX_REQUESTS_PER_SECOND)
    document_ref: str | None = Field(default=None, max_length=300)
    notes: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def _shape(self):
        if self.window_start.tzinfo is None or self.window_end.tzinfo is None:
            raise ValueError("Window times must include a timezone")
        bad = sorted(set(self.allowed_methods) - set(SAFE_SCAN_METHODS))
        if bad:
            raise ValueError(f"Unsupported scan methods: {', '.join(bad)}")
        return self


class Decision(BaseModel):
    note: str | None = Field(default=None, max_length=1000)


def _authz_out(a: ScanAuthorization, names: dict) -> dict:
    return {
        "id": str(a.id), "asset_id": str(a.asset_id), "asset": names.get(a.asset_id),
        "requested_by": names.get(a.requested_by), "approved_by": names.get(a.approved_by) if a.approved_by else None,
        "approved_at": a.approved_at, "authorized_ranges": a.authorized_ranges, "allowed_methods": a.allowed_methods,
        "window_start": a.window_start, "window_end": a.window_end, "max_requests_per_second": a.max_requests_per_second,
        "status": a.status.value, "effective_status": effective_status(a), "document_ref": a.document_ref,
        "notes": a.notes, "decision_note": a.decision_note, "created_at": a.created_at,
    }


def _names(db: DbSession, rows: list[ScanAuthorization]) -> dict:
    out: dict = {}
    uids = {x for r in rows for x in (r.requested_by, r.approved_by) if x}
    for u in db.scalars(select(User).where(User.id.in_(uids))) if uids else []:
        out[u.id] = u.full_name
    aids = {r.asset_id for r in rows}
    for a in db.scalars(select(Asset).where(Asset.id.in_(aids))) if aids else []:
        out[a.id] = a.name
    return out


def _can_see_all(p: Principal) -> bool:
    return "scan.approve" in p.permissions


def _authz(db: DbSession, p: Principal, authz_id: uuid.UUID) -> ScanAuthorization:
    a = db.get(ScanAuthorization, authz_id)
    if a is None or a.organization_id != _tenant(p) or (not _can_see_all(p) and a.requested_by != p.user.id):
        raise HTTPException(404, "Scan authorization not found")
    return a


@router.get("/scan-authorizations")
def list_authorizations(status: ScanStatus | None = None, asset_id: uuid.UUID | None = None,
                        limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                        p: Principal = Depends(require_any("scan.create", "scan.approve")), db: DbSession = Depends(get_db)):
    org = _tenant(p)
    stmt = select(ScanAuthorization).where(ScanAuthorization.organization_id == org)
    if not _can_see_all(p):  # requesters see their own requests only
        stmt = stmt.where(ScanAuthorization.requested_by == p.user.id)
    if status:
        stmt = stmt.where(ScanAuthorization.status == status)
    if asset_id:
        stmt = stmt.where(ScanAuthorization.asset_id == asset_id)
    rows = list(db.scalars(stmt.order_by(ScanAuthorization.created_at.desc()).limit(limit).offset(offset)))
    names = _names(db, rows)
    return [_authz_out(r, names) for r in rows]


def _validate_request(db: DbSession, p: Principal, body: AuthzIn, asset: Asset) -> list[str]:
    if asset.retired_at is not None:
        raise HTTPException(409, "Asset is retired")
    if asset.authorization_status != AuthzStatus.verified:
        raise HTTPException(409, "Verify ownership of this asset before requesting a scan")
    policy = _policy(db, p.org_id)
    blocked = sorted(set(body.allowed_methods) - set(policy.allowed_methods))
    if blocked:
        raise HTTPException(422, f"Your company's security policy does not allow: {', '.join(blocked)}")
    if body.max_requests_per_second > policy.max_requests_per_second:
        raise HTTPException(422, f"Request rate exceeds your company's limit of {policy.max_requests_per_second}/s")
    start, end, now = as_utc(body.window_start), as_utc(body.window_end), utcnow()
    if end <= start:
        raise HTTPException(422, "The window must end after it starts")
    if end <= now:
        raise HTTPException(422, "The window has already ended")
    if end - start > MAX_WINDOW:
        raise HTTPException(422, f"A window may not exceed {MAX_WINDOW.days} days")
    ranges: list[str] = []
    for r in body.authorized_ranges:
        try:
            norm = targets.check_scope_entry(asset.asset_type.value, r)
        except targets.TargetError as e:
            raise HTTPException(422, f"{r}: {e}") from None
        if not targets.in_scope(asset.asset_type.value, asset.target, norm):
            raise HTTPException(422, f"{norm} is outside this asset's verified scope ({asset.target})")
        ranges.append(norm)
    return sorted(set(ranges))


@router.post("/scan-authorizations", status_code=201)
def request_authorization(body: AuthzIn, p: Principal = Depends(require("scan.create")), db: DbSession = Depends(get_db)):
    asset = _asset(db, p, body.asset_id)
    ranges = _validate_request(db, p, body, asset)
    az = ScanAuthorization(
        organization_id=p.org_id, asset_id=asset.id, requested_by=p.user.id, authorized_ranges=ranges,
        allowed_methods=sorted(set(body.allowed_methods)), window_start=as_utc(body.window_start),
        window_end=as_utc(body.window_end), max_requests_per_second=body.max_requests_per_second,
        document_ref=body.document_ref, notes=body.notes, status=ScanStatus.requested)
    db.add(az)
    db.flush()
    _audit(db, p, "scan_authorization.requested", "scan_authorization", az.id,
           {"asset": asset.target, "ranges": ranges, "methods": az.allowed_methods})
    db.commit()
    return _authz_out(az, _names(db, [az]))


@router.get("/scan-authorizations/options")
def authorization_options(p: Principal = Depends(require_any("scan.create", "scan.approve")), db: DbSession = Depends(get_db)):
    """What a request form may offer: the company policy's limits (readable without policy.manage)."""
    policy = _policy(db, _tenant(p) and p.org_id)
    return {"allowed_methods": [m for m in SAFE_SCAN_METHODS if m in policy.allowed_methods],
            "max_requests_per_second": policy.max_requests_per_second, "max_window_days": MAX_WINDOW.days}


@router.get("/scan-authorizations/{authz_id}")
def get_authorization(authz_id: uuid.UUID, p: Principal = Depends(require_any("scan.create", "scan.approve")),
                      db: DbSession = Depends(get_db)):
    a = _authz(db, p, authz_id)
    return _authz_out(a, _names(db, [a]))


@router.post("/scan-authorizations/{authz_id}/approve")
def approve_authorization(authz_id: uuid.UUID, body: Decision | None = None,
                          p: Principal = Depends(require("scan.approve")), db: DbSession = Depends(get_db)):
    a = _authz(db, p, authz_id)
    if a.status != ScanStatus.requested:
        raise HTTPException(409, f"Only requested authorizations can be approved (this one is {a.status.value})")
    if a.requested_by == p.user.id:
        _audit(db, p, "scan_authorization.self_approval_blocked", "scan_authorization", a.id, outcome="denied")
        db.commit()
        raise HTTPException(403, "You cannot approve your own request; another approver must")
    asset = db.get(Asset, a.asset_id)
    if asset is None or asset.retired_at is not None or asset.authorization_status != AuthzStatus.verified:
        raise HTTPException(409, "The asset is no longer verified")
    if as_utc(a.window_end) <= utcnow():
        raise HTTPException(409, "The requested window has already ended")
    policy = _policy(db, p.org_id)  # policy may have tightened since the request
    if set(a.allowed_methods) - set(policy.allowed_methods) or a.max_requests_per_second > policy.max_requests_per_second:
        raise HTTPException(409, "The request no longer complies with the company security policy")
    a.status, a.approved_by, a.approved_at = ScanStatus.approved, p.user.id, utcnow()
    a.decision_note = body.note if body else None
    _audit(db, p, "scan_authorization.approved", "scan_authorization", a.id,
           {"asset": asset.target, "window_end": as_utc(a.window_end).isoformat()})
    db.commit()
    return _authz_out(a, _names(db, [a]))


@router.post("/scan-authorizations/{authz_id}/reject")
def reject_authorization(authz_id: uuid.UUID, body: Decision, p: Principal = Depends(require("scan.approve")),
                         db: DbSession = Depends(get_db)):
    a = _authz(db, p, authz_id)
    if a.status != ScanStatus.requested:
        raise HTTPException(409, f"Only requested authorizations can be rejected (this one is {a.status.value})")
    if not body.note or len(body.note.strip()) < 3:
        raise HTTPException(422, "Give a reason for rejecting")
    a.status, a.decision_note = ScanStatus.rejected, body.note.strip()
    _audit(db, p, "scan_authorization.rejected", "scan_authorization", a.id, {"reason": a.decision_note})
    db.commit()
    return _authz_out(a, _names(db, [a]))


@router.post("/scan-authorizations/{authz_id}/cancel")
def cancel_authorization(authz_id: uuid.UUID, body: Decision | None = None,
                         p: Principal = Depends(require_any("scan.create", "scan.approve", "scan.cancel")),
                         db: DbSession = Depends(get_db)):
    """Approvers may withdraw any open authorization (this is the kill switch); requesters only their own pending one."""
    a = _authz(db, p, authz_id)
    if a.status not in (ScanStatus.requested, ScanStatus.approved):
        raise HTTPException(409, f"This authorization is already {a.status.value}")
    approver = "scan.approve" in p.permissions
    if not approver and not (a.requested_by == p.user.id and a.status == ScanStatus.requested):
        raise HTTPException(403, "Only an approver can withdraw an approved authorization")
    a.status, a.decision_note = ScanStatus.cancelled, (body.note if body else None) or "Cancelled"
    _audit(db, p, "scan_authorization.cancelled", "scan_authorization", a.id, {"reason": a.decision_note})
    db.commit()
    return _authz_out(a, _names(db, [a]))
