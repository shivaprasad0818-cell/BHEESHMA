"""Permission catalog and role definitions for BHEESHMA.

Single source of truth used by the DB seeder, the RBAC dependency, and tests.
Deny by default: a permission that is not listed here does not exist.
"""
from __future__ import annotations

# Role levels: lower number = more privileged. Used by escalation guards.
ROLE_LEVELS = {
    "super_admin": 0,
    "company_admin": 1,
    "security_manager": 2,
    "penetration_tester": 3,
    "security_analyst": 4,
    "viewer": 5,
}

PERMISSIONS: dict[str, str] = {
    "company.create": "Register a new company",
    "company.update": "Edit company details",
    "company.suspend": "Suspend, reactivate or deactivate a company",
    "company.delete": "Delete a company (soft delete, data retained)",
    "company.view": "View company information",
    "subscription.manage": "Configure plans and scan limits",
    "platform.config": "Manage platform configuration",
    "user.view": "View users and their login history",
    "user.create": "Create users",
    "user.update": "Edit users, activate or deactivate",
    "user.assign_role": "Assign or revoke roles",
    "policy.manage": "Configure company security policies",
    "asset.create": "Register assets",
    "asset.update": "Edit or retire assets",
    "asset.view": "View assets",
    "scan.create": "Request a scan",
    "scan.approve": "Approve scan scope and schedule",
    "scan.execute": "Run an approved scan",
    "scan.cancel": "Cancel a scan",
    "vulnerability.view": "View vulnerabilities",
    "vulnerability.update": "Update or classify vulnerabilities",
    "evidence.upload": "Attach evidence to findings",
    "remediation.manage": "Create and track remediation tasks",
    "ai.analyze": "Run AI analysis on evidence-backed findings",
    "report.generate": "Generate reports",
    "report.submit": "Submit reports for review",
    "report.approve": "Approve reports for client release",
    "report.download": "Download reports",
    "audit.view": "View audit logs",
}

_ALL = set(PERMISSIONS)

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "super_admin": set(_ALL),
    "company_admin": {
        "company.view", "user.view", "user.create", "user.update", "user.assign_role",
        "policy.manage", "asset.create", "asset.update", "asset.view",
        "scan.create", "scan.approve", "scan.cancel", "vulnerability.view",
        "remediation.manage", "ai.analyze", "report.generate",
        "report.approve", "report.download", "audit.view",
    },
    "security_manager": {
        "asset.create", "asset.update", "asset.view", "scan.create",
        "scan.approve", "scan.execute", "scan.cancel", "vulnerability.view",
        "vulnerability.update", "evidence.upload", "remediation.manage",
        "ai.analyze", "report.generate", "report.approve", "report.download",
    },
    "penetration_tester": {
        "asset.view", "scan.create", "scan.execute", "scan.cancel",
        "vulnerability.view", "vulnerability.update", "evidence.upload",
        "ai.analyze", "report.submit", "report.download",
    },
    "security_analyst": {
        "asset.view", "vulnerability.view", "vulnerability.update",
        "remediation.manage", "ai.analyze", "report.download",
    },
    "viewer": {
        "asset.view", "vulnerability.view", "report.download",
    },
}

# Permissions that only a platform-level (organization_id NULL) account may hold.
PLATFORM_ONLY = {
    "company.create", "company.update", "company.suspend", "company.delete",
    "subscription.manage", "platform.config",
}

assert all(p in PERMISSIONS for perms in ROLE_PERMISSIONS.values() for p in perms)  # nosec B101 - import-time catalog consistency check

# Default ceiling for a newly approved company: everything the tenant roles may
# hold. The Super Admin can narrow it per organization.
DEFAULT_TENANT_CEILING = sorted(
    set().union(*(p for r, p in ROLE_PERMISSIONS.items() if r != "super_admin")) - PLATFORM_ONLY
)

DASHBOARD_ROUTES = {
    "super_admin": "/admin",
    "company_admin": "/company",
    "security_manager": "/manager",
    "penetration_tester": "/tester",
    "security_analyst": "/analyst",
    "viewer": "/client",
}


def can_assign(assigner_role: str, target_role: str, org_ceiling: set[str]) -> bool:
    """Escalation guard: assigner must outrank the target role, and the target
    role's permissions must stay inside the organisation's ceiling."""
    if ROLE_LEVELS[assigner_role] >= ROLE_LEVELS[target_role]:
        return False
    if assigner_role != "super_admin":
        if ROLE_PERMISSIONS[target_role] & PLATFORM_ONLY:
            return False
        if not ROLE_PERMISSIONS[target_role] <= org_ceiling:
            return False
    return True
