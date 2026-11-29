"""Per-IP rate limiting for unauthenticated auth endpoints.

With REDIS_URL set the counters are shared by every API worker (fixed one-minute window, atomic INCR + EXPIRE).
Without Redis, or if Redis is unreachable, it falls back to an in-process sliding window: still a limit, but each worker
counts separately, so the effective limit is multiplied by the number of workers. The fallback is logged once.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session as DbSession

from app.audit.logger import record
from app.authz.deps import client_ip
from app.core.runtime_config import load_config

WINDOW_SECONDS = 60
_hits: dict[str, deque[float]] = defaultdict(deque)
_lock = threading.Lock()
log = logging.getLogger("bheeshma.ratelimit")
_redis = None
_warned = False


def _client():
    global _redis
    url = os.environ.get("REDIS_URL", "").strip()
    if not url:
        return None
    if _redis is None:
        import redis
        _redis = redis.Redis.from_url(url, socket_timeout=0.5, socket_connect_timeout=0.5)
    return _redis


def _redis_hit(key: str, limit: int) -> tuple[bool, int, bool] | None:
    """(blocked, retry_after, first_excess) or None when Redis is unavailable."""
    global _warned
    try:
        r = _client()
        if r is None:
            return None
        bucket = f"bheeshma:rl:{key}:{int(time.time() // WINDOW_SECONDS)}"
        pipe = r.pipeline()
        pipe.incr(bucket)
        pipe.expire(bucket, WINDOW_SECONDS + 5)
        count = pipe.execute()[0]
        retry = WINDOW_SECONDS - int(time.time() % WINDOW_SECONDS)
        return count > limit, max(1, retry), count == limit + 1
    except Exception:       # noqa: BLE001 - any Redis failure must degrade, not break login
        if not _warned:
            log.warning("Redis rate limiting unavailable; using per-process limits")
            _warned = True
        return None


def reset() -> None:
    global _redis, _warned
    with _lock:
        _hits.clear()
    try:
        r = _client()
        if r is not None:                       # tests share one Redis; start each from empty windows
            for k in r.scan_iter("bheeshma:rl:*"):
                r.delete(k)
    except Exception:  # noqa: BLE001
        pass
    _redis, _warned = None, False


def enforce(request: Request, db: DbSession, scope: str) -> None:
    limit = load_config(db, "api").login_attempts_per_ip_per_minute
    ip = client_ip(request) or "unknown"
    now = time.monotonic()
    key = f"{scope}:{ip}"
    shared = _redis_hit(key, limit)
    if shared is not None:
        blocked, retry, first_excess = shared
        if blocked:
            if first_excess:
                record(db, "ratelimit.exceeded", outcome="denied", ip=ip, detail={"scope": scope})
                db.commit()
            raise HTTPException(429, "Too many requests. Try again later.", headers={"Retry-After": str(retry)})
        return
    with _lock:
        window = _hits[key]
        while window and now - window[0] > WINDOW_SECONDS:
            window.popleft()
        if len(window) >= limit:
            retry = max(1, int(WINDOW_SECONDS - (now - window[0])))
            first_excess = len(window) == limit
            window.append(now)  # keep counting so sustained abuse stays blocked
            blocked = True
        else:
            window.append(now)
            blocked = False
    if blocked:
        if first_excess:
            record(db, "ratelimit.exceeded", outcome="denied", ip=ip, detail={"scope": scope})
            db.commit()
        raise HTTPException(429, "Too many requests. Try again later.", headers={"Retry-After": str(retry)})
