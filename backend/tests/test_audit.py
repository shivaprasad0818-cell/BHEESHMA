import sys
from sqlalchemy import select, text

from app.audit.logger import verify_chain
from app.models.models import AuditLog

API = "/api/v1"


def _actions(db):
    return [r.action for r in db.scalars(select(AuditLog).order_by(AuditLog.id))]


def test_login_failure_success_logout_user_and_role_events_recorded(client, auth, login, make_org, make_user, db, outbox):
    org = make_org("Acme")
    make_user(org, "company_admin", "a@acme.example.com")
    target = make_user(org, "viewer", "v@acme.example.com")
    login("a@acme.example.com", "wrong-Password-1!")
    h = auth("a@acme.example.com")
    client.post(f"{API}/users", headers=h, json={"email": "n@acme.example.com", "full_name": "New User", "role": "viewer"})
    client.put(f"{API}/users/{target.id}/role", headers=h, json={"role": "security_analyst"})
    client.post(f"{API}/auth/logout", headers=h)
    seen = set(_actions(db))
    assert {"login.failed", "login.success", "user.created", "role.changed", "logout"} <= seen


def test_audit_rows_are_attributable_and_carry_details(client, auth, make_org, make_user, db):
    org = make_org("Acme")
    admin = make_user(org, "company_admin", "a@acme.example.com")
    target = make_user(org, "security_manager", "m@acme.example.com")
    client.put(f"{API}/users/{target.id}/role", headers=auth("a@acme.example.com"), json={"role": "viewer"})
    row = db.scalar(select(AuditLog).where(AuditLog.action == "role.changed"))
    assert row.actor_id == admin.id and row.organization_id == org.id
    assert row.detail == {"from": ["security_manager"], "to": "viewer"}


def test_chain_verifies_when_untouched(client, auth, make_org, make_user, db):
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    auth("v@acme.example.com")
    assert verify_chain(db) == (True, None)


def test_tampering_is_detected(client, auth, make_org, make_user, owner_db):
    db = owner_db
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    auth("v@acme.example.com")
    first = db.scalar(select(AuditLog).order_by(AuditLog.id))
    first.outcome = "tampered"
    db.commit()
    assert verify_chain(db) == (False, first.id)


def test_deletion_is_detected(client, auth, make_org, make_user, owner_db):
    db = owner_db
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    client.post(f"{API}/auth/login", json={"email": "v@acme.example.com", "password": "bad-Password-1!"})
    auth("v@acme.example.com")
    auth("v@acme.example.com")
    rows = list(db.scalars(select(AuditLog).order_by(AuditLog.id)))
    assert len(rows) >= 3  # delete a middle row; tail truncation needs an external anchor
    db.delete(rows[1])
    db.commit()
    ok, bad = verify_chain(db)
    assert ok is False and bad == rows[2].id


def test_verify_endpoint_is_platform_only(client, auth, super_admin, make_org, make_user):
    make_user(make_org("Acme"), "company_admin", "a@acme.example.com")
    assert client.get(f"{API}/audit/verify", headers=auth("a@acme.example.com")).status_code == 403
    r = client.get(f"{API}/audit/verify", headers=auth("root@bheeshma.example.com"))
    assert r.status_code == 200 and r.json() == {"intact": True, "first_invalid_id": None, "anchor_problems": [], "ok": True}


def test_audit_log_has_no_update_or_delete_api(client, auth, super_admin):
    h = auth("root@bheeshma.example.com")
    for method in ("put", "patch", "delete", "post"):
        assert getattr(client, method)(f"{API}/audit", headers=h).status_code == 405


def test_login_history_endpoint(client, auth, login, make_org, make_user):
    org = make_org("Acme")
    make_user(org, "company_admin", "a@acme.example.com")
    target = make_user(org, "viewer", "v@acme.example.com")
    login("v@acme.example.com", "wrong-Password-1!")
    login("v@acme.example.com")
    hist = client.get(f"{API}/users/{target.id}/login-history", headers=auth("a@acme.example.com")).json()
    assert [h["action"] for h in hist][:2] == ["login.success", "login.failed"]


def _seed_rows(client, auth, make_org, make_user):
    make_user(make_org("Acme"), "viewer", "v@acme.example.com")
    for _ in range(3):
        auth("v@acme.example.com")


def test_anchor_detects_tail_truncation(client, auth, make_org, make_user, owner_db, monkeypatch, tmp_path):
    db = owner_db
    from app.audit import anchor
    monkeypatch.setenv("AUDIT_ANCHOR_FILE", str(tmp_path / "anchors.jsonl"))
    _seed_rows(client, auth, make_org, make_user)
    a = anchor.write_anchor(db)
    assert a["count"] == db.query(AuditLog).count() and anchor.full_check(db)["ok"] is True
    auth("v@acme.example.com")                                  # more activity after the anchor is fine
    assert anchor.full_check(db)["ok"] is True
    last = db.scalar(select(AuditLog).where(AuditLog.id == a["last_id"]))
    db.delete(last)                                              # cut off the anchored head: the chain alone still verifies
    db.commit()
    for r in db.scalars(select(AuditLog).where(AuditLog.id > a["last_id"])):
        db.delete(r)
    db.commit()
    res = anchor.full_check(db)
    assert res["intact"] is True and res["ok"] is False and "missing" in res["anchor_problems"][0]


def test_anchor_detects_rewritten_row(client, auth, make_org, make_user, owner_db, monkeypatch, tmp_path):
    db = owner_db
    from app.audit import anchor
    monkeypatch.setenv("AUDIT_ANCHOR_FILE", str(tmp_path / "anchors.jsonl"))
    _seed_rows(client, auth, make_org, make_user)
    a = anchor.write_anchor(db)
    row = db.get(AuditLog, a["last_id"])
    row.row_hash = "f" * 64
    db.commit()
    assert any("differs" in p for p in anchor.full_check(db)["anchor_problems"])


def test_anchor_cli(client, auth, make_org, make_user, db, monkeypatch, tmp_path, capsys):
    from app.audit import anchor
    monkeypatch.setenv("AUDIT_ANCHOR_FILE", str(tmp_path / "a.jsonl"))
    _seed_rows(client, auth, make_org, make_user)
    monkeypatch.setattr(sys, "argv", ["anchor"])
    assert anchor.main() == 0
    monkeypatch.setattr(sys, "argv", ["anchor", "--verify"])
    assert anchor.main() == 0
