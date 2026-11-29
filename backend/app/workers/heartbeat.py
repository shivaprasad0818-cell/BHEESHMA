"""Worker heartbeats and queue depth, stored in Redis.

Scan workers (Stage 7) call beat() every few seconds. The Super Admin's
monitoring view reads them. If REDIS_URL is not set the platform reports that
plainly rather than showing invented workers.
"""
from __future__ import annotations

import json
import os
import time

PREFIX = "bheeshma:worker:"
QUEUE_KEY = "scans"          # Celery queue name used by the scan workers
HEARTBEAT_TTL = 90           # seconds a heartbeat survives without renewal
STALE_AFTER = 45             # seconds without a beat before a worker shows as stale


def get_redis():
    """Return a Redis client, or None when REDIS_URL is not configured."""
    url = os.environ.get("REDIS_URL", "").strip()
    if not url:
        return None
    import redis
    return redis.Redis.from_url(url, socket_timeout=2, socket_connect_timeout=2, decode_responses=True)


def beat(worker_id: str, info: dict | None = None, client=None) -> None:
    client = client or get_redis()
    if client is None:
        return
    payload = {"worker_id": worker_id, "last_seen": time.time(), **(info or {})}
    client.setex(PREFIX + worker_id, HEARTBEAT_TTL, json.dumps(payload))


CAPS_KEY = "bheeshma:worker-caps"


def publish_caps(caps: dict, client=None) -> None:
    """The worker publishes which scan methods it can actually run, so an API without scan tools (e.g. on Vercel) reports truthfully."""
    client = client or get_redis()
    if client is not None:
        client.setex(CAPS_KEY, HEARTBEAT_TTL, json.dumps(caps))


def read_caps(client=None) -> dict | None:
    try:
        client = client or get_redis()
        raw = client.get(CAPS_KEY) if client is not None else None
        return json.loads(raw) if raw else None
    except Exception:  # noqa: BLE001 - unreachable Redis means "unknown", reported as no worker
        return None


def snapshot(client) -> dict:
    now = time.time()
    workers = []
    for key in client.scan_iter(match=PREFIX + "*"):
        raw = client.get(key)
        if not raw:
            continue
        data = json.loads(raw)
        age = max(0.0, now - float(data.get("last_seen", 0)))
        workers.append({**data, "age_seconds": round(age, 1),
                        "status": "online" if age <= STALE_AFTER else "stale"})
    workers.sort(key=lambda w: w["worker_id"])
    return {"workers": workers, "queue_depth": int(client.llen(QUEUE_KEY))}


def status() -> dict:
    client = get_redis()
    if client is None:
        return {"configured": False, "reachable": False, "workers": [], "queue_depth": None,
                "message": "REDIS_URL is not set. Configure Redis to run and monitor scan workers."}
    try:
        return {"configured": True, "reachable": True, "message": None, **snapshot(client)}
    except Exception as exc:  # connection refused, timeout, auth failure
        return {"configured": True, "reachable": False, "workers": [], "queue_depth": None,
                "message": f"Redis is configured but unreachable: {exc.__class__.__name__}"}
