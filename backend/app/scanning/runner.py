"""Scan worker: claims queued jobs from the database, re-checks every safety gate, runs the adapters, stores evidence.

Run with:  python -m app.scanning.runner
A job is only ever claimed by one worker (row lock on PostgreSQL). Web (ZAP) jobs never overlap because ZAP is shared.
"""
from __future__ import annotations

import logging
import os
import socket
import time
import uuid
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.assets.router import PolicyIn
from app.audit.logger import record
from app.core.runtime_config import get_secret, load_config
from app.core.security import as_utc, utcnow
from app.db.session import SessionLocal, set_tenant_context
from app.models.models import Asset, Organization, ScanAuthorization, ScanJob, ScanStatus
from app.scanning import guard, ingest, source
from app.scanning.base import AdapterError, AdapterUnavailable, RateLimiter, ScanCancelled, ScanContext, ScanTimeout
from app.scanning.registry import METHOD_ADAPTER, capabilities
from app.workers import heartbeat

log = logging.getLogger("bheeshma.runner")
STALE_GRACE = 120  # seconds beyond a job's timeout before it is declared lost


def _finish(db: DbSession, job: ScanJob, status: ScanStatus, error: str | None, detail: dict | None = None) -> None:
    job.status, job.error, job.finished_at = status, (error or None) and error[:1000], utcnow()
    record(db, f"scan.{status.value}", organization_id=job.organization_id, resource_type="scan_job", resource_id=str(job.id),
           outcome="success" if status == ScanStatus.completed else "failure", detail={"error": error, **(detail or {})} if error or detail else {})
    db.commit()


def claim_next(db: DbSession, worker_id: str) -> uuid.UUID | None:
    web_busy = db.scalar(select(func.count()).select_from(ScanJob).where(ScanJob.status == ScanStatus.running, ScanJob.module == "web")) or 0
    stmt = select(ScanJob).where(ScanJob.status == ScanStatus.queued, ScanJob.cancel_requested.is_(False))
    if web_busy:
        stmt = stmt.where(ScanJob.module != "web")
    job = db.scalar(stmt.order_by(ScanJob.created_at).limit(1).with_for_update(skip_locked=True))
    if job is None:
        return None
    job.status, job.started_at, job.worker_id = ScanStatus.running, utcnow(), worker_id
    db.commit()
    return job.id


def reap_stale(db: DbSession) -> int:
    n = 0
    for job in db.scalars(select(ScanJob).where(ScanJob.status == ScanStatus.running)):
        if job.started_at and utcnow() > as_utc(job.started_at) + timedelta(seconds=job.timeout_seconds + STALE_GRACE):
            _finish(db, job, ScanStatus.timed_out, "The worker stopped reporting; the scan was marked as timed out")
            n += 1
    return n


def execute(db: DbSession, job_id: uuid.UUID) -> ScanStatus:
    job = db.get(ScanJob, job_id)
    asset, authz, org = db.get(Asset, job.asset_id), db.get(ScanAuthorization, job.authorization_id), db.get(Organization, job.organization_id)
    source_dir = None
    try:
        policy = PolicyIn(**(org.security_policy or {}))
        try:
            ips = guard.check_job(asset=asset, authz=authz, methods=job.methods, targets=job.targets, policy_methods=policy.allowed_methods,
                                  policy_rps=policy.max_requests_per_second)
        except guard.GuardError as e:
            _finish(db, job, ScanStatus.failed, f"Blocked by the scope guard: {e}")
            return job.status
        caps = capabilities(db)
        cfg = load_config(db, "scanner")
        settings = {"bandit_enabled": cfg.bandit_enabled, "semgrep_enabled": cfg.semgrep_enabled, "zap_url": cfg.zap_url,
                    "zap_api_key": get_secret(db, "scanner", "zap_api_key")}
        rps = min(authz.max_requests_per_second, policy.max_requests_per_second)
        deadline = time.monotonic() + max(5.0, min(job.timeout_seconds, (as_utc(authz.window_end) - utcnow()).total_seconds()))

        def cancelled() -> bool:
            db.refresh(job, ["cancel_requested"])
            return bool(job.cancel_requested)

        params = dict(job.params or {})
        if "static_analysis" in job.methods:
            try:
                source_dir = source.extract(job.organization_id, params.get("upload_id", ""))
            except (source.ArchiveError, OSError) as e:
                _finish(db, job, ScanStatus.failed, f"Source archive unavailable: {e}")
                return job.status
            params["source_dir"] = source_dir
        groups: dict = {}
        for m in job.methods:
            groups.setdefault(METHOD_ADAPTER[m], []).append(m)
        ok, errors, skipped = 0, [], []
        for adapter, methods in groups.items():
            usable = [m for m in methods if caps[m]["available"]]
            if not usable:
                skipped.append(f"{adapter.TOOL}: {caps[methods[0]]['reason']}")
                continue
            skipped += [f"{m}: {caps[m]['reason']}" for m in methods if m not in usable]
            ctx = ScanContext(methods=tuple(usable), targets=list(job.targets), ips=ips, rps=rps, deadline=deadline, params=params,
                              asset_type=asset.asset_type.value, cancelled=cancelled, limiter=RateLimiter(rps), settings=settings)
            try:
                result = adapter.run(ctx)
                ingest.save_result(db, job, result)
                db.commit()
                ok += 1
            except AdapterUnavailable as e:
                skipped.append(f"{adapter.TOOL}: {e}")
            except (AdapterError, ValueError, OSError) as e:
                db.rollback()
                errors.append(f"{adapter.TOOL}: {e}")
        asset = db.get(Asset, job.asset_id)
        asset.last_scan_at = utcnow()
        note = "; ".join(errors + [f"skipped {s}" for s in skipped])
        if ok == 0:
            _finish(db, job, ScanStatus.failed, note or "Nothing ran")
        else:
            _finish(db, job, ScanStatus.completed, note or None, {"adapters_ok": ok})
        return job.status
    except ScanCancelled:
        db.rollback()
        _finish(db, job, ScanStatus.cancelled, "Cancelled by an operator")
    except ScanTimeout:
        db.rollback()
        _finish(db, job, ScanStatus.timed_out, "The scan reached its time limit or authorization window and was stopped")
    except Exception as e:                       # never leave a job stuck in "running"
        db.rollback()
        log.exception("scan %s crashed", job_id)
        _finish(db, job, ScanStatus.failed, f"Unexpected error: {e.__class__.__name__}")
    finally:
        source.discard(source_dir)
        if "static_analysis" in (job.methods or []) and job.params.get("upload_id"):
            source.delete_upload(job.organization_id, job.params["upload_id"])
    return job.status


def worker_session() -> DbSession:
    db = SessionLocal()
    set_tenant_context(db, None, True)     # workers act for every tenant; each job is still checked against its own organization
    return db


def main(poll_seconds: float = 3.0, once: bool = False) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    worker_id = f"{socket.gethostname()}-{os.getpid()}"
    log.info("worker %s started", worker_id)
    last_beat = 0.0
    while True:
        db = worker_session()
        try:
            if time.monotonic() - last_beat > 10:
                try:
                    heartbeat.beat(worker_id, {"current_job": None})
                    from app.scanning.registry import capabilities
                    heartbeat.publish_caps(capabilities(db))
                except Exception:
                    log.warning("heartbeat failed")
                reap_stale(db)
                last_beat = time.monotonic()
            job_id = claim_next(db, worker_id)
            if job_id:
                try:
                    heartbeat.beat(worker_id, {"current_job": str(job_id)})
                except Exception:
                    pass
                log.info("running scan %s", job_id)
                execute(db, job_id)
                continue
        finally:
            db.close()
        if once:
            return
        time.sleep(poll_seconds)


if __name__ == "__main__":
    main()
