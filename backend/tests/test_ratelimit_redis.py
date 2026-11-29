"""Shared (Redis) rate limiting. Needs a throwaway Redis: TEST_REDIS_URL=redis://127.0.0.1:6390/0"""
import os
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.core import ratelimit
from app.models.models import AuditLog

URL = os.environ.get("TEST_REDIS_URL")


def req(ip="203.0.113.9"):
    return SimpleNamespace(client=SimpleNamespace(host=ip), headers={})


def limit(db):
    from app.core.runtime_config import load_config
    return load_config(db, "api").login_attempts_per_ip_per_minute


@pytest.mark.skipif(not URL, reason="TEST_REDIS_URL not set")
def test_limit_is_shared_across_workers(db, monkeypatch):
    monkeypatch.setenv("REDIS_URL", URL)
    ratelimit.reset()
    n = limit(db)
    for _ in range(n):
        ratelimit.enforce(req(), db, "login")
    ratelimit._hits.clear()                       # a second worker has its own empty memory; Redis still knows
    with pytest.raises(HTTPException) as e:
        ratelimit.enforce(req(), db, "login")
    assert e.value.status_code == 429 and int(e.value.headers["Retry-After"]) >= 1
    ratelimit.enforce(req("203.0.113.10"), db, "login")       # other clients unaffected
    assert len(db.scalars(select(AuditLog).where(AuditLog.action == "ratelimit.exceeded")).all()) == 1


def test_unreachable_redis_falls_back_to_memory(db, monkeypatch):
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:1/0")
    ratelimit.reset()
    for _ in range(limit(db)):
        ratelimit.enforce(req(), db, "login")
    with pytest.raises(HTTPException) as e:
        ratelimit.enforce(req(), db, "login")
    assert e.value.status_code == 429
