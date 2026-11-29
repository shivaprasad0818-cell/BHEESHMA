from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException
from pydantic import ValidationError
from sqlalchemy.orm import Session as DbSession

from app.audit.logger import record
from app.authz.deps import Principal, get_principal, require
from app.authz.permissions import PERMISSIONS, PLATFORM_ONLY, ROLE_LEVELS, ROLE_PERMISSIONS
from app.config_admin import status as checks
from app.core.runtime_config import CATEGORIES, load_config, public_view, save_config
from app.db.session import get_db

router = APIRouter(prefix="/config", tags=["system-configuration"])
meta_router = APIRouter(prefix="/meta", tags=["meta"])


@meta_router.get("/roles")
def roles_and_permissions(_: Principal = Depends(get_principal)):
    """The permission catalog and role matrix. Static, non-sensitive, needed by every dashboard."""
    return {
        "permissions": [{"code": c, "description": d, "platform_only": c in PLATFORM_ONLY}
                        for c, d in sorted(PERMISSIONS.items())],
        "roles": [{"name": r, "level": ROLE_LEVELS[r], "permissions": sorted(ROLE_PERMISSIONS[r])}
                  for r in sorted(ROLE_LEVELS, key=ROLE_LEVELS.get)],
    }


def _admin(p: Principal = Depends(require("platform.config"))) -> Principal:
    if not p.is_platform:  # belt and braces: platform.config is platform-only already
        raise HTTPException(403, "Platform administrators only")
    return p


@router.get("")
def all_settings(p: Principal = Depends(_admin), db: DbSession = Depends(get_db)):
    return {name: public_view(name, load_config(db, name)) for name in CATEGORIES}


@router.get("/scanners/status")
def scanners_status(p: Principal = Depends(_admin), db: DbSession = Depends(get_db)):
    return checks.scanner_status(db)


@router.get("/ai/status")
def ai_status(p: Principal = Depends(_admin), db: DbSession = Depends(get_db)):
    return checks.ai_status(db)


@router.get("/database")
def database(p: Principal = Depends(_admin), db: DbSession = Depends(get_db)):
    return checks.database_status(db)


@router.get("/{category}")
def get_category(category: str, p: Principal = Depends(_admin), db: DbSession = Depends(get_db)):
    if category not in CATEGORIES:
        raise HTTPException(404, "Unknown configuration category")
    return public_view(category, load_config(db, category))


@router.put("/{category}")
def put_category(category: str, body: dict = Body(...), p: Principal = Depends(_admin),
                 db: DbSession = Depends(get_db)):
    """Replace a category. Omitted fields return to their defaults. For secret
    fields: omit or null keeps the stored value, "" clears it, a string replaces it."""
    if category not in CATEGORIES:
        raise HTTPException(404, "Unknown configuration category")
    # Clients echo `<field>_configured`; those are read-only and not part of the input.
    body = {k: v for k, v in body.items() if not k.endswith("_configured")}
    try:
        incoming = CATEGORIES[category].model_validate(body)
    except ValidationError as exc:
        raise HTTPException(422, exc.errors(include_url=False, include_context=False, include_input=False))
    changed = save_config(db, category, incoming, p.user.id)
    record(db, "config.changed", actor_id=p.user.id, resource_type="config", resource_id=category,
           ip=p.ip, detail={"fields": changed})  # field names only, never values
    db.commit()
    return public_view(category, load_config(db, category))
