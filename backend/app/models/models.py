"""SQLAlchemy 2.0 models for BHEESHMA (18 tables).

Every tenant-owned table has organization_id (indexed, NOT NULL). Tenant
scoping is enforced by the repository layer and PostgreSQL RLS (see db/rls.sql).
"""
from __future__ import annotations

import enum
import uuid
from datetime import datetime

from sqlalchemy import (
    JSON, Boolean, DateTime, Enum, Float, ForeignKey, Index, Integer, String,
    Text, UniqueConstraint, func,
)
from sqlalchemy.dialects.postgresql import INET, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


IPType = String(45).with_variant(INET(), "postgresql")


def _uuid():
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


def org_fk(nullable: bool = False):
    return mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="RESTRICT"),
        nullable=nullable, index=True,
    )


# ---- enums -----------------------------------------------------------------
class OrgStatus(str, enum.Enum):
    pending = "pending"; active = "active"; suspended = "suspended"
    rejected = "rejected"; deactivated = "deactivated"; deleted = "deleted"

class AssetType(str, enum.Enum):
    domain = "domain"; ip = "ip"; server = "server"; web_app = "web_app"
    api = "api"; internal_network = "internal_network"

class AuthzStatus(str, enum.Enum):
    unverified = "unverified"; pending = "pending"; verified = "verified"; revoked = "revoked"

class ScanStatus(str, enum.Enum):
    requested = "requested"; approved = "approved"; queued = "queued"
    running = "running"; completed = "completed"; failed = "failed"
    cancelled = "cancelled"; timed_out = "timed_out"; rejected = "rejected"

class Severity(str, enum.Enum):
    critical = "critical"; high = "high"; medium = "medium"; low = "low"; info = "info"

class VulnStatus(str, enum.Enum):
    open = "open"; confirmed = "confirmed"; in_remediation = "in_remediation"
    resolved = "resolved"; accepted_risk = "accepted_risk"; false_positive = "false_positive"

class ReportStatus(str, enum.Enum):
    draft = "draft"; submitted = "submitted"; approved = "approved"; released = "released"


# ---- tenancy and identity ----------------------------------------------------
class Organization(TimestampMixin, Base):
    __tablename__ = "organizations"
    id: Mapped[uuid.UUID] = _uuid()
    name: Mapped[str] = mapped_column(String(200), unique=True)
    legal_name: Mapped[str | None] = mapped_column(String(300))
    contact_email: Mapped[str] = mapped_column(String(320))
    status: Mapped[OrgStatus] = mapped_column(Enum(OrgStatus), default=OrgStatus.pending, index=True)
    permission_ceiling: Mapped[list] = mapped_column(JSON, default=list)  # set by Super Admin
    security_policy: Mapped[dict] = mapped_column(JSON, default=dict)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", use_alter=True, name="fk_org_approved_by"))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status_reason: Mapped[str | None] = mapped_column(Text)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Subscription(TimestampMixin, Base):
    __tablename__ = "subscriptions"
    id: Mapped[uuid.UUID] = _uuid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    plan: Mapped[str] = mapped_column(String(50))
    max_assets: Mapped[int] = mapped_column(Integer)
    max_scans_per_month: Mapped[int] = mapped_column(Integer)
    max_users: Mapped[int] = mapped_column(Integer)
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ends_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (UniqueConstraint("organization_id", "plan", "starts_at"),)


class User(TimestampMixin, Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = _uuid()
    organization_id: Mapped[uuid.UUID | None] = org_fk(nullable=True)  # NULL = platform account
    email: Mapped[str] = mapped_column(String(320), unique=True)
    full_name: Mapped[str] = mapped_column(String(200))
    password_hash: Mapped[str] = mapped_column(String(255))  # Argon2id
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    mfa_secret_enc: Mapped[str | None] = mapped_column(String(255))  # encrypted TOTP secret
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    password_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    roles: Mapped[list["UserRole"]] = relationship(back_populates="user", foreign_keys="UserRole.user_id")


class Role(TimestampMixin, Base):
    __tablename__ = "roles"
    id: Mapped[uuid.UUID] = _uuid()
    organization_id: Mapped[uuid.UUID | None] = org_fk(nullable=True)  # NULL = system role
    name: Mapped[str] = mapped_column(String(80))
    level: Mapped[int] = mapped_column(Integer)  # see ROLE_LEVELS
    is_system: Mapped[bool] = mapped_column(Boolean, default=False)
    __table_args__ = (UniqueConstraint("organization_id", "name"),)


class Permission(Base):
    __tablename__ = "permissions"
    id: Mapped[uuid.UUID] = _uuid()
    code: Mapped[str] = mapped_column(String(80), unique=True)
    description: Mapped[str] = mapped_column(String(300))


class RolePermission(Base):
    __tablename__ = "role_permissions"
    role_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)
    permission_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True)


class UserRole(Base):
    __tablename__ = "user_roles"
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    role_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)
    organization_id: Mapped[uuid.UUID | None] = org_fk(nullable=True)
    assigned_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    assigned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    user: Mapped[User] = relationship(back_populates="roles", foreign_keys=[user_id])


class Session(Base):
    __tablename__ = "sessions"
    id: Mapped[uuid.UUID] = _uuid()
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    organization_id: Mapped[uuid.UUID | None] = org_fk(nullable=True)
    refresh_token_hash: Mapped[str] = mapped_column(String(128), unique=True)
    token_family: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), index=True)  # reuse detection
    ip_address: Mapped[str | None] = mapped_column(IPType)
    user_agent: Mapped[str | None] = mapped_column(String(400))
    device_label: Mapped[str | None] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# ---- assets and scanning -----------------------------------------------------
class Asset(TimestampMixin, Base):
    __tablename__ = "assets"
    id: Mapped[uuid.UUID] = _uuid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    name: Mapped[str] = mapped_column(String(200))
    asset_type: Mapped[AssetType] = mapped_column(Enum(AssetType))
    target: Mapped[str] = mapped_column(String(500))  # domain, IP, CIDR or URL
    business_owner: Mapped[str | None] = mapped_column(String(200))
    environment: Mapped[str] = mapped_column(String(30), default="production")
    criticality: Mapped[int] = mapped_column(Integer, default=3)  # 1 (low) .. 5 (critical)
    authorization_status: Mapped[AuthzStatus] = mapped_column(Enum(AuthzStatus), default=AuthzStatus.unverified)
    ownership_proof: Mapped[dict | None] = mapped_column(JSON)  # method, token, verified_at, document ref
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # soft retire; history is kept
    __table_args__ = (UniqueConstraint("organization_id", "target"),)


class ScanAuthorization(TimestampMixin, Base):
    """Approved testing scope. Immutable once approved; changes create a new row."""
    __tablename__ = "scan_authorizations"
    id: Mapped[uuid.UUID] = _uuid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id"), index=True)
    requested_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    authorized_ranges: Mapped[list] = mapped_column(JSON)  # CIDRs and domains
    allowed_methods: Mapped[list] = mapped_column(JSON)    # subset of safe profile allowlist
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    max_requests_per_second: Mapped[int] = mapped_column(Integer, default=5)
    status: Mapped[ScanStatus] = mapped_column(Enum(ScanStatus), default=ScanStatus.requested)
    document_ref: Mapped[str | None] = mapped_column(String(300))
    notes: Mapped[str | None] = mapped_column(Text)
    decision_note: Mapped[str | None] = mapped_column(Text)  # reason given on reject / cancel


class ScanJob(TimestampMixin, Base):
    __tablename__ = "scan_jobs"
    id: Mapped[uuid.UUID] = _uuid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id"), index=True)
    authorization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scan_authorizations.id"))
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    module: Mapped[str] = mapped_column(String(30))  # recon|network|web|tls|source
    profile: Mapped[str] = mapped_column(String(60))
    status: Mapped[ScanStatus] = mapped_column(Enum(ScanStatus), default=ScanStatus.queued, index=True)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=3600)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    methods: Mapped[list] = mapped_column(JSON, default=list)   # allowlisted scan methods this job runs
    targets: Mapped[list] = mapped_column(JSON, default=list)   # each one inside the authorization's ranges
    params: Mapped[dict] = mapped_column(JSON, default=dict)    # e.g. tls_ports, upload_id
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str | None] = mapped_column(Text)
    worker_id: Mapped[str | None] = mapped_column(String(100))


class ScanResult(Base):
    __tablename__ = "scan_results"
    id: Mapped[uuid.UUID] = _uuid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    scan_job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    tool: Mapped[str] = mapped_column(String(40))
    tool_version: Mapped[str | None] = mapped_column(String(40))
    raw_output_ref: Mapped[str | None] = mapped_column(String(400))  # object path
    raw_output_sha256: Mapped[str | None] = mapped_column(String(64))
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    log: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# ---- findings -----------------------------------------------------------------
class Vulnerability(TimestampMixin, Base):
    __tablename__ = "vulnerabilities"
    id: Mapped[uuid.UUID] = _uuid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id"), index=True)
    scan_result_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scan_results.id"))
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text)
    cve_ids: Mapped[list] = mapped_column(JSON, default=list)
    cwe_id: Mapped[str | None] = mapped_column(String(20))
    cvss_vector: Mapped[str | None] = mapped_column(String(120))
    cvss_score: Mapped[float | None] = mapped_column(Float)
    severity: Mapped[Severity] = mapped_column(Enum(Severity), index=True)
    status: Mapped[VulnStatus] = mapped_column(Enum(VulnStatus), default=VulnStatus.open, index=True)
    verified: Mapped[bool] = mapped_column(Boolean, default=False)  # scanner-originated or human-confirmed
    ai_assessment: Mapped[dict | None] = mapped_column(JSON)  # always carries evidence_ids; labelled non-verified
    fingerprint: Mapped[str] = mapped_column(String(64))  # dedupe across scans
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        UniqueConstraint("organization_id", "asset_id", "fingerprint"),
        Index("ix_vuln_org_sev_status", "organization_id", "severity", "status"),
    )


class VulnerabilityEvidence(Base):
    __tablename__ = "vulnerability_evidence"
    id: Mapped[uuid.UUID] = _uuid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True)
    scan_result_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scan_results.id"))
    kind: Mapped[str] = mapped_column(String(30))  # scanner_output|request_response|screenshot|file|note
    content: Mapped[str | None] = mapped_column(Text)
    file_ref: Mapped[str | None] = mapped_column(String(400))
    sha256: Mapped[str | None] = mapped_column(String(64))
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class RemediationTask(TimestampMixin, Base):
    __tablename__ = "remediation_tasks"
    id: Mapped[uuid.UUID] = _uuid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    title: Mapped[str] = mapped_column(String(300))
    recommendation: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(30), default="open")
    due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Report(TimestampMixin, Base):
    __tablename__ = "reports"
    id: Mapped[uuid.UUID] = _uuid()
    organization_id: Mapped[uuid.UUID] = org_fk()
    scan_job_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scan_jobs.id"))
    title: Mapped[str] = mapped_column(String(300))
    status: Mapped[ReportStatus] = mapped_column(Enum(ReportStatus), default=ReportStatus.draft)
    generated_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    file_refs: Mapped[dict] = mapped_column(JSON, default=dict)  # {"pdf": ..., "html": ..., "csv": ...}
    content_sha256: Mapped[str | None] = mapped_column(String(64))
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id"))
    include_unreviewed: Mapped[bool] = mapped_column(Boolean, default=False)
    submitted_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    released_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_note: Mapped[str | None] = mapped_column(Text)
    snapshot_json: Mapped[str | None] = mapped_column(Text)      # used when REPORT_STORAGE=db (no persistent disk, e.g. serverless)


# ---- audit and notifications ----------------------------------------------------
class AuditLog(Base):
    """Append-only. Each row stores hash = SHA256(prev_hash || canonical row)."""
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    organization_id: Mapped[uuid.UUID | None] = org_fk(nullable=True)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), index=True)
    action: Mapped[str] = mapped_column(String(80), index=True)
    resource_type: Mapped[str | None] = mapped_column(String(60))
    resource_id: Mapped[str | None] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(20), default="success")
    ip_address: Mapped[str | None] = mapped_column(IPType)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    row_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


class SystemSetting(Base):
    """Platform-wide configuration, one row per category. Secrets inside `value`
    are Fernet-encrypted and never returned by the API."""
    __tablename__ = "system_settings"
    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class Notification(Base):
    __tablename__ = "notifications"
    id: Mapped[uuid.UUID] = _uuid()
    organization_id: Mapped[uuid.UUID | None] = org_fk(nullable=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(40))
    message: Mapped[str] = mapped_column(String(500))
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
