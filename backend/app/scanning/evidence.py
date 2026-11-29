"""Raw tool output is kept as evidence outside the database, addressed by its SHA-256."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from app.scanning.base import MAX_RAW_BYTES


def evidence_dir() -> Path:
    d = Path(os.environ.get("EVIDENCE_DIR") or (Path(__file__).resolve().parents[2] / "data" / "evidence"))
    d.mkdir(parents=True, exist_ok=True)
    return d


def store_raw(org_id, job_id, tool: str, text: str) -> tuple[str, str]:
    data = text.encode("utf-8", "replace")[:MAX_RAW_BYTES]
    digest = hashlib.sha256(data).hexdigest()
    rel = Path(str(org_id)) / str(job_id) / f"{tool}-{digest[:12]}.txt"
    full = evidence_dir() / rel
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_bytes(data)
    os.chmod(full, 0o600)
    return str(rel), digest


def read_raw(ref: str) -> bytes:
    full = (evidence_dir() / ref).resolve()
    if evidence_dir().resolve() not in full.parents:
        raise ValueError("Invalid evidence reference")
    return full.read_bytes()
