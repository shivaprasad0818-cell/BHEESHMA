from __future__ import annotations

from datetime import timedelta

from app.core.security import as_utc, utcnow
from app.models.models import Asset, AuthzStatus, ScanAuthorization, ScanStatus

MAX_WINDOW = timedelta(days=30)


def effective_status(a: ScanAuthorization, now=None) -> str:
    now = now or utcnow()
    if a.status == ScanStatus.approved and as_utc(a.window_end) <= now:
        return "expired"
    return a.status.value


def authorization_usable(a: ScanAuthorization, asset: Asset, now=None) -> tuple[bool, str]:
    """Single gate Stage 7 must call before any scan runs. Returns (ok, reason)."""
    now = now or utcnow()
    if a.organization_id != asset.organization_id or a.asset_id != asset.id:
        return False, "Authorization does not belong to this asset"
    if asset.retired_at is not None:
        return False, "Asset is retired"
    if asset.authorization_status != AuthzStatus.verified:
        return False, "Asset ownership is not verified"
    if a.status != ScanStatus.approved:
        return False, f"Authorization is {a.status.value}"
    if now < as_utc(a.window_start):
        return False, "Authorization window has not started"
    if now >= as_utc(a.window_end):
        return False, "Authorization window has ended"
    return True, "ok"
