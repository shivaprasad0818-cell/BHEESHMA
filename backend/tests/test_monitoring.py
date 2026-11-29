import json
import time
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.audit.logger import record
from app.core.security import utcnow
from app.models.models import Asset, AssetType, AuditLog, ScanAuthorization, ScanJob, ScanStatus
from app.workers import heartbeat
from tests.conftest import PASSWORD

API = "/api/v1"
ROOT = "root@bheeshma.example.com"


def _alerts(client, h, hours=24):
    return client.get(f"{API}/monitoring/security", headers=h, params={"hours": hours}).json()


def _types(body):
    return {a["type"] for a in body["alerts"]}


@pytest.mark.parametrize("path", ["/monitoring/security", "/monitoring/scans", "/monitoring/workers",
                                  "/monitoring/analytics", "/platform/overview"])
def test_monitoring_is_super_admin_only(client, auth, make_org, make_user, path):
    assert client.get(f"{API}{path}").status_code == 401
    make_user(make_org("Acme"), "company_admin", "a@acme.example.com")  # even audit.view holders
    assert client.get(f"{API}{path}", headers=auth("a@acme.example.com")).status_code == 403


def test_credential_stuffing_detected_from_one_ip(client, auth, super_admin, db):
    for i in range(6):
        record(db, "login.failed", outcome="failure", ip="203.0.113.9",
               detail={"email": f"victim{i}@example.com", "reason": "unknown_user"})
    record(db, "login.failed", outcome="failure", ip="198.51.100.1", detail={"email": "x@example.com", "reason": "unknown_user"})
    db.commit()
    body = _alerts(client, auth(ROOT))
    stuffing = [a for a in body["alerts"] if a["type"] == "credential_stuffing"]
    assert len(stuffing) == 1 and stuffing[0]["subject"] == "203.0.113.9" and stuffing[0]["severity"] == "high"
    assert body["failed_logins"]["total"] == 7
    assert body["failed_logins"]["top_ips"][0] == {"ip": "203.0.113.9", "failures": 6, "distinct_accounts": 6}
    assert body["failed_logins"]["by_reason"] == {"unknown_user": 7}


def test_no_false_alert_for_a_few_failures(client, auth, super_admin, db):
    for i in range(4):
        record(db, "login.failed", outcome="failure", ip="203.0.113.9", detail={"email": f"u{i}@example.com", "reason": "unknown_user"})
    db.commit()
    assert _alerts(client, auth(ROOT))["alerts"] == []


def test_brute_force_against_one_account(client, auth, super_admin, make_org, make_user, db):
    u = make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    for _ in range(10):
        record(db, "login.failed", actor_id=u.id, organization_id=u.organization_id, outcome="failure",
               ip="203.0.113.5", detail={"reason": "bad_password"})
    db.commit()
    alert = next(a for a in _alerts(client, auth(ROOT))["alerts"] if a["type"] == "brute_force")
    assert alert["subject"] == "v@acme.example.com"


def test_lockout_shows_in_locked_accounts_and_alerts_then_unlock_clears(client, auth, login, super_admin, make_org, make_user):
    org = make_org("Acme")
    make_user(org, "company_admin", "a@acme.example.com")
    target = make_user(org, "viewer", "v@acme.example.com")
    for _ in range(5):
        login("v@acme.example.com", "wrong-Password-1!")
    h = auth(ROOT)
    body = _alerts(client, h)
    assert [x["email"] for x in body["locked_accounts"]] == ["v@acme.example.com"]
    assert "account_locked" in _types(body)
    assert client.post(f"{API}/users/{target.id}/unlock", headers=auth("a@acme.example.com")).status_code == 200
    assert _alerts(client, h)["locked_accounts"] == []
    assert login("v@acme.example.com").status_code == 200


def test_refresh_token_reuse_is_a_high_alert(client, login, auth, super_admin, make_org, make_user):
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    login("v@acme.example.com")
    old = client.cookies.get("bheeshma_refresh")
    client.post(f"{API}/auth/refresh")
    client.cookies.set("bheeshma_refresh", old, path="/api/v1/auth")
    assert client.post(f"{API}/auth/refresh").status_code == 401
    client.cookies.clear()
    body = _alerts(client, auth(ROOT))
    alert = next(a for a in body["alerts"] if a["type"] == "token_reuse")
    assert alert["severity"] == "high" and alert["subject"] == "v@acme.example.com"
    assert body["alerts"][0]["severity"] == "high"  # sorted most severe first


def test_new_login_location_only_for_users_with_history(client, auth, super_admin, make_org, make_user, owner_db):
    db = owner_db
    org = make_org("Acme")
    veteran, newbie = make_user(org, "viewer", "old@acme.example.com"), make_user(org, "viewer", "new@acme.example.com")
    old_row = record(db, "login.success", actor_id=veteran.id, organization_id=org.id, ip="192.0.2.10")
    old_row.created_at = utcnow() - timedelta(days=5)
    record(db, "login.success", actor_id=veteran.id, organization_id=org.id, ip="192.0.2.99")  # new place
    record(db, "login.success", actor_id=newbie.id, organization_id=org.id, ip="192.0.2.50")   # first ever
    db.commit()
    locs = [a for a in _alerts(client, auth(ROOT))["alerts"] if a["type"] == "new_login_location"]
    assert [a["subject"] for a in locs] == ["old@acme.example.com"] and "192.0.2.99" in locs[0]["detail"]


def test_authz_probing_flagged(client, auth, super_admin, make_org, make_user, db):
    u = make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    h = auth("v@acme.example.com")
    for _ in range(10):
        client.get(f"{API}/users", headers=h)
    body = _alerts(client, auth(ROOT))
    assert "authz_probing" in _types(body) and body["permission_denials"] == 10


def test_window_excludes_old_events(client, auth, super_admin, owner_db):
    db = owner_db
    row = record(db, "login.failed", outcome="failure", ip="203.0.113.9", detail={"email": "a@example.com", "reason": "unknown_user"})
    row.created_at = utcnow() - timedelta(hours=30)
    db.commit()
    assert _alerts(client, auth(ROOT), hours=24)["failed_logins"]["total"] == 0
    assert _alerts(client, auth(ROOT), hours=48)["failed_logins"]["total"] == 1


# ---- scans ---------------------------------------------------------------------------------------
@pytest.fixture
def jobs(db, make_org, make_user):
    org = make_org("Acme")
    user = make_user(org, "penetration_tester", "t@acme.example.com")
    asset = Asset(organization_id=org.id, name="web", asset_type=AssetType.domain, target="app.acme.example.com")
    db.add(asset); db.flush()
    authz = ScanAuthorization(organization_id=org.id, asset_id=asset.id, requested_by=user.id,
                              authorized_ranges=["app.acme.example.com"], allowed_methods=["port_scan"],
                              window_start=utcnow(), window_end=utcnow())
    db.add(authz); db.flush()

    def add(status, **kw):
        j = ScanJob(organization_id=org.id, asset_id=asset.id, authorization_id=authz.id, created_by=user.id,
                    module="network", profile="safe", status=status, **kw)
        db.add(j); db.flush()
        return j
    made = {
        "overdue": add(ScanStatus.running, started_at=utcnow() - timedelta(hours=3), timeout_seconds=600, worker_id="w1"),
        "fresh": add(ScanStatus.running, started_at=utcnow(), timeout_seconds=3600),
        "queued": add(ScanStatus.queued),
        "failed": add(ScanStatus.failed, error="nmap exited 1"),
    }
    db.commit()
    return made


def test_scan_monitor_counts_overdue_and_queue_age(client, auth, super_admin, jobs):
    body = client.get(f"{API}/monitoring/scans", headers=auth(ROOT)).json()
    assert body["counts"]["running"] == 2 and body["counts"]["queued"] == 1 and body["counts"]["failed"] == 1
    assert body["overdue_running"] == 1 and body["oldest_queued_age_seconds"] >= 0
    overdue = next(j for j in body["jobs"] if j["overdue"])
    assert overdue["company"] == "Acme" and overdue["target"] == "app.acme.example.com" and overdue["worker_id"] == "w1"
    only_failed = client.get(f"{API}/monitoring/scans", headers=auth(ROOT), params={"status": "failed"}).json()
    assert [j["error"] for j in only_failed["jobs"]] == ["nmap exited 1"]


# ---- workers -------------------------------------------------------------------------------------
class FakeRedis:
    def __init__(self, data=None, queue=0, fail=False):
        self.data, self.queue, self.fail = data or {}, queue, fail

    def scan_iter(self, match=None):
        if self.fail:
            raise ConnectionError("down")
        return [k for k in self.data if k.startswith(match.rstrip("*"))]

    def get(self, key):
        return self.data.get(key)

    def llen(self, key):
        return self.queue


def test_workers_report_not_configured_without_redis(client, auth, super_admin, monkeypatch):
    monkeypatch.delenv("REDIS_URL", raising=False)
    body = client.get(f"{API}/monitoring/workers", headers=auth(ROOT)).json()
    assert body["configured"] is False and body["workers"] == [] and "REDIS_URL" in body["message"]


def test_workers_online_and_stale(client, auth, super_admin, monkeypatch):
    now = time.time()
    data = {
        heartbeat.PREFIX + "w1": json.dumps({"worker_id": "w1", "last_seen": now - 5, "current_job": "abc"}),
        heartbeat.PREFIX + "w2": json.dumps({"worker_id": "w2", "last_seen": now - 80}),
    }
    monkeypatch.setattr(heartbeat, "get_redis", lambda: FakeRedis(data, queue=7))
    body = client.get(f"{API}/monitoring/workers", headers=auth(ROOT)).json()
    assert body["reachable"] is True and body["queue_depth"] == 0  # queue depth is the number of queued scan jobs in the database
    assert {w["worker_id"]: w["status"] for w in body["workers"]} == {"w1": "online", "w2": "stale"}


def test_workers_redis_outage_reported(client, auth, super_admin, monkeypatch):
    monkeypatch.setattr(heartbeat, "get_redis", lambda: FakeRedis(fail=True))
    body = client.get(f"{API}/monitoring/workers", headers=auth(ROOT)).json()
    assert body["configured"] is True and body["reachable"] is False and "ConnectionError" in body["message"]


def test_beat_writes_heartbeat_with_ttl():
    class Capture:
        def setex(self, key, ttl, value):
            self.args = (key, ttl, json.loads(value))
    c = Capture()
    heartbeat.beat("w9", {"current_job": None}, client=c)
    assert c.args[0] == heartbeat.PREFIX + "w9" and c.args[1] == heartbeat.HEARTBEAT_TTL and c.args[2]["worker_id"] == "w9"


# ---- analytics / overview -----------------------------------------------------------------------
def test_analytics_daily_series(client, auth, login, super_admin, make_org, make_user):
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    login("v@acme.example.com", "wrong-Password-1!")
    login("v@acme.example.com")
    days = client.get(f"{API}/monitoring/analytics", headers=auth(ROOT), params={"days": 3}).json()["days"]
    assert len(days) == 3
    today = days[-1]
    assert today["logins_failed"] == 1 and today["logins_success"] >= 2  # viewer + the super admin's own login
    assert days[0]["logins_failed"] == 0
