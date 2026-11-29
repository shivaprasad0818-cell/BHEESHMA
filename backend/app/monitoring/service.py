"""Security monitoring computed from the audit trail and scan tables."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.core.security import as_utc, utcnow
from app.models.models import (
    Asset, AuditLog, Organization, ScanJob, ScanStatus, User,
)

# Detection thresholds (within the selected window)
STUFFING_ACCOUNTS = 5      # one IP failing against this many distinct accounts
BRUTE_FORCE_FAILURES = 10  # one account with this many failures
AUTHZ_PROBING_DENIALS = 10 # one user denied this many times
MAX_ROWS = 50_000

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
WATCHED = ("login.failed", "login.success", "account.locked", "session.reuse_detected",
           "authz.denied", "ratelimit.exceeded")


def security_overview(db: DbSession, hours: int) -> dict:
    now = utcnow()
    since = now - timedelta(hours=hours)
    rows = list(db.scalars(
        select(AuditLog).where(AuditLog.created_at >= since, AuditLog.action.in_(WATCHED))
        .order_by(AuditLog.id.desc()).limit(MAX_ROWS)))

    actor_ids = {r.actor_id for r in rows if r.actor_id}
    emails = {u.id: u.email for u in db.scalars(select(User).where(User.id.in_(actor_ids)))} if actor_ids else {}

    def who(r: AuditLog) -> str:
        return emails.get(r.actor_id) or (r.detail or {}).get("email") or "unknown"

    failed = [r for r in rows if r.action == "login.failed"]
    by_ip: dict[str, dict] = defaultdict(lambda: {"failures": 0, "accounts": set()})
    by_account: Counter = Counter()
    for r in failed:
        ip = r.ip_address or "unknown"
        by_ip[ip]["failures"] += 1
        by_ip[ip]["accounts"].add(who(r))
        by_account[who(r)] += 1

    alerts: list[dict] = []
    for ip, d in by_ip.items():
        if len(d["accounts"]) >= STUFFING_ACCOUNTS:
            alerts.append({"type": "credential_stuffing", "severity": "high", "subject": ip,
                           "detail": f"{d['failures']} failed logins across {len(d['accounts'])} accounts"})
    for acct, n in by_account.items():
        if n >= BRUTE_FORCE_FAILURES:
            alerts.append({"type": "brute_force", "severity": "medium", "subject": acct,
                           "detail": f"{n} failed logins against one account"})
    for r in rows:
        if r.action == "session.reuse_detected":
            alerts.append({"type": "token_reuse", "severity": "high", "subject": who(r),
                           "detail": "A rotated refresh token was replayed; the session family was revoked",
                           "at": r.created_at})
        elif r.action == "account.locked":
            alerts.append({"type": "account_locked", "severity": "medium", "subject": who(r),
                           "detail": "Account locked after repeated failed logins", "at": r.created_at})
    denials = Counter(who(r) for r in rows if r.action == "authz.denied")
    for acct, n in denials.items():
        if n >= AUTHZ_PROBING_DENIALS:
            alerts.append({"type": "authz_probing", "severity": "medium", "subject": acct,
                           "detail": f"{n} permission denials; possible probing"})
    limited = Counter(r.ip_address or "unknown" for r in rows if r.action == "ratelimit.exceeded")
    for ip, n in limited.items():
        alerts.append({"type": "rate_limited", "severity": "low", "subject": ip,
                       "detail": "Exceeded the login rate limit"})

    # Logins from an IP a user has never used before (only for users with history).
    successes = [r for r in rows if r.action == "login.success" and r.actor_id and r.ip_address]
    if successes:
        actors = {r.actor_id for r in successes}
        prior = defaultdict(set)
        for actor, ip in db.execute(
            select(AuditLog.actor_id, AuditLog.ip_address).where(
                AuditLog.action == "login.success", AuditLog.created_at < since,
                AuditLog.actor_id.in_(actors)).distinct()):
            prior[actor].add(ip)
        seen = set()
        for r in successes:
            key = (r.actor_id, r.ip_address)
            if prior[r.actor_id] and r.ip_address not in prior[r.actor_id] and key not in seen:
                seen.add(key)
                alerts.append({"type": "new_login_location", "severity": "low", "subject": who(r),
                               "detail": f"First successful login from {r.ip_address}", "at": r.created_at})

    alerts.sort(key=lambda a: SEVERITY_ORDER[a["severity"]])
    locked = [
        {"user_id": str(u.id), "email": u.email, "organization_id": str(u.organization_id) if u.organization_id else None,
         "locked_until": u.locked_until}
        for u in db.scalars(select(User).where(User.locked_until.is_not(None)))
        if as_utc(u.locked_until) > now
    ]
    return {
        "window_hours": hours,
        "failed_logins": {
            "total": len(failed),
            "by_reason": dict(Counter((r.detail or {}).get("reason", "unknown") for r in failed)),
            "top_ips": [{"ip": ip, "failures": d["failures"], "distinct_accounts": len(d["accounts"])}
                        for ip, d in sorted(by_ip.items(), key=lambda kv: -kv[1]["failures"])[:10]],
            "top_accounts": [{"account": a, "failures": n} for a, n in by_account.most_common(10)],
        },
        "successful_logins": sum(1 for r in rows if r.action == "login.success"),
        "permission_denials": sum(denials.values()),
        "token_reuse_events": sum(1 for r in rows if r.action == "session.reuse_detected"),
        "locked_accounts": locked,
        "alerts": alerts,
        "truncated": len(rows) >= MAX_ROWS,
    }


def scan_monitor(db: DbSession, status: ScanStatus | None, limit: int) -> dict:
    now = utcnow()
    counts = {s.value: 0 for s in ScanStatus}
    for st, n in db.execute(select(ScanJob.status, func.count()).group_by(ScanJob.status)):
        counts[st.value] = n
    q = (select(ScanJob, Organization.name, Asset.target)
         .join(Organization, Organization.id == ScanJob.organization_id)
         .join(Asset, Asset.id == ScanJob.asset_id).order_by(ScanJob.created_at.desc()))
    if status:
        q = q.where(ScanJob.status == status)
    jobs = []
    for job, org_name, target in db.execute(q.limit(limit)):
        overdue = bool(
            job.status == ScanStatus.running and job.started_at
            and as_utc(job.started_at) + timedelta(seconds=job.timeout_seconds) < now)
        jobs.append({
            "id": str(job.id), "company": org_name, "target": target, "module": job.module,
            "profile": job.profile, "status": job.status.value, "created_at": job.created_at,
            "started_at": job.started_at, "finished_at": job.finished_at, "worker_id": job.worker_id,
            "error": job.error, "overdue": overdue, "cancel_requested": job.cancel_requested,
        })
    oldest = db.scalar(select(func.min(ScanJob.created_at)).where(ScanJob.status == ScanStatus.queued))
    return {
        "counts": counts, "jobs": jobs,
        "overdue_running": sum(1 for j in jobs if j["overdue"]),
        "oldest_queued_age_seconds": None if oldest is None else int((now - as_utc(oldest)).total_seconds()),
    }


def analytics(db: DbSession, days: int) -> dict:
    now = utcnow()
    start = (now - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    series = {(start + timedelta(days=i)).date().isoformat(): {
        "scans_created": 0, "logins_success": 0, "logins_failed": 0, "companies_registered": 0}
        for i in range(days)}

    def bucket(ts, field):
        day = as_utc(ts).date().isoformat()
        if day in series:
            series[day][field] += 1

    for ts in db.scalars(select(ScanJob.created_at).where(ScanJob.created_at >= start)):
        bucket(ts, "scans_created")
    for action, ts in db.execute(select(AuditLog.action, AuditLog.created_at).where(
            AuditLog.created_at >= start, AuditLog.action.in_(("login.success", "login.failed",
                                                               "company.registered", "company.created")))):
        bucket(ts, {"login.success": "logins_success", "login.failed": "logins_failed"}.get(
            action, "companies_registered"))
    return {"days": [{"date": d, **v} for d, v in series.items()]}
