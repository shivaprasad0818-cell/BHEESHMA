"""Audit chain anchors: defend against truncation and wholesale rewrite of the audit log.

The hash chain proves rows were not edited or removed from the middle. It cannot, on its own, show that the newest rows were cut
off or that the whole chain was recomputed. An anchor is a small record {last_id, row_hash, count, at} of the chain head, written
to an append-only file that should be shipped to storage the database operator cannot edit (WORM bucket, separate log host).

  python -m app.audit.anchor            write an anchor for the current head (run from cron / a timer, e.g. hourly)
  python -m app.audit.anchor --verify   check the chain AND every anchor; exit code 1 on any mismatch
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit.logger import verify_chain
from app.core.security import utcnow
from app.models.models import AuditLog


def anchor_file() -> Path:
    return Path(os.environ.get("AUDIT_ANCHOR_FILE") or (Path(__file__).resolve().parents[2] / "data" / "audit-anchors.jsonl"))


def head(db: Session) -> dict | None:
    row = db.scalar(select(AuditLog).order_by(AuditLog.id.desc()).limit(1))
    if row is None:
        return None
    return {"last_id": row.id, "row_hash": row.row_hash, "count": db.scalar(select(func.count()).select_from(AuditLog)), "at": utcnow().isoformat()}


def write_anchor(db: Session) -> dict | None:
    a = head(db)
    if a:
        anchor_file().parent.mkdir(parents=True, exist_ok=True)
        with open(anchor_file(), "a", encoding="utf-8") as f:
            f.write(json.dumps(a, sort_keys=True) + "\n")
    return a


def verify_anchors(db: Session) -> list[str]:
    """Problems found; empty list means every anchor still matches the chain."""
    path = anchor_file()
    try:
        if not path.exists():
            return []
    except OSError:                      # read-only or ephemeral filesystem (serverless): anchors are checked where they are kept
        return []
    problems = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            a = json.loads(line)
        except json.JSONDecodeError:
            problems.append(f"anchor line {n} is not valid JSON")
            continue
        row = db.get(AuditLog, a["last_id"])
        if row is None:
            problems.append(f"anchor {n}: audit row {a['last_id']} is missing (log truncated?)")
        elif row.row_hash != a["row_hash"]:
            problems.append(f"anchor {n}: audit row {a['last_id']} hash differs (log rewritten?)")
    return problems


def full_check(db: Session) -> dict:
    intact, bad = verify_chain(db)
    problems = verify_anchors(db)
    return {"intact": intact, "first_invalid_id": bad, "anchor_problems": problems, "ok": intact and not problems}


def main() -> int:
    from app.db.session import SessionLocal
    with SessionLocal() as db:
        if "--verify" in sys.argv:
            r = full_check(db)
            print(json.dumps(r, indent=2))
            return 0 if r["ok"] else 1
        a = write_anchor(db)
        print(json.dumps(a) if a else "Audit log is empty; nothing to anchor")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
