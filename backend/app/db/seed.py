"""Seed permissions and system roles; optionally create the first Super Admin.

The first Super Admin comes from environment variables, never from code:
  BHEESHMA_ADMIN_EMAIL, BHEESHMA_ADMIN_PASSWORD, BHEESHMA_ADMIN_NAME (optional)
Run:  python -m app.db.seed
"""
from __future__ import annotations

import os

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.logger import record
from app.authz.permissions import PERMISSIONS, ROLE_LEVELS, ROLE_PERMISSIONS
from app.core.security import hash_password, utcnow, validate_password_policy
from app.models.models import Permission, Role, RolePermission, User, UserRole


def seed_rbac(db: Session) -> None:
    perms = {p.code: p for p in db.scalars(select(Permission))}
    for code, desc in PERMISSIONS.items():
        if code not in perms:
            perms[code] = Permission(code=code, description=desc)
            db.add(perms[code])
    db.flush()

    roles = {r.name: r for r in db.scalars(select(Role).where(Role.organization_id.is_(None)))}
    for name, level in ROLE_LEVELS.items():
        if name not in roles:
            roles[name] = Role(organization_id=None, name=name, level=level, is_system=True)
            db.add(roles[name])
    db.flush()

    for name, wanted in ROLE_PERMISSIONS.items():
        role = roles[name]
        have = {
            rp.permission_id
            for rp in db.scalars(select(RolePermission).where(RolePermission.role_id == role.id))
        }
        target = {perms[c].id for c in wanted}
        for pid in target - have:
            db.add(RolePermission(role_id=role.id, permission_id=pid))
        for rp in db.scalars(select(RolePermission).where(RolePermission.role_id == role.id)):
            if rp.permission_id not in target:
                db.delete(rp)
    db.commit()


def create_super_admin(db: Session, email: str, password: str, full_name: str = "Platform Administrator") -> User:
    email = email.strip().lower()
    problems = validate_password_policy(password, email)
    if problems:
        raise ValueError("Super Admin password " + "; ".join(problems))
    user = User(
        organization_id=None, email=email, full_name=full_name,
        password_hash=hash_password(password), email_verified_at=utcnow(),
        password_changed_at=utcnow(),
    )
    db.add(user)
    db.flush()
    role = db.scalar(select(Role).where(Role.name == "super_admin", Role.organization_id.is_(None)))
    db.add(UserRole(user_id=user.id, role_id=role.id, organization_id=None, assigned_by=user.id))
    record(db, "user.created", actor_id=user.id, resource_type="user", resource_id=str(user.id),
           detail={"role": "super_admin", "via": "seed"})
    db.commit()
    return user


def main() -> None:
    from app.db.session import SessionLocal
    with SessionLocal() as db:
        seed_rbac(db)
        email, password = os.environ.get("BHEESHMA_ADMIN_EMAIL"), os.environ.get("BHEESHMA_ADMIN_PASSWORD")
        if not (email and password):
            print("RBAC seeded. Set BHEESHMA_ADMIN_EMAIL and BHEESHMA_ADMIN_PASSWORD to create the Super Admin.")
            return
        if db.scalar(select(User).where(User.email == email.strip().lower())):
            print("Super Admin already exists; nothing to do.")
            return
        create_super_admin(db, email, password, os.environ.get("BHEESHMA_ADMIN_NAME", "Platform Administrator"))
        print(f"Super Admin {email} created.")


if __name__ == "__main__":
    main()
