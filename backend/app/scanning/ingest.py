"""Turn adapter findings into Vulnerability + Evidence rows. Only what a tool reported is stored."""
from __future__ import annotations

import hashlib

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app.core.security import utcnow
from app.models.models import ScanJob, ScanResult, Severity, VulnStatus, Vulnerability, VulnerabilityEvidence
from app.scanning.base import MAX_EVIDENCE_CHARS, AdapterResult
from app.scanning.evidence import store_raw

MAX_FINDINGS = 2000
KEEP_STATUS = (VulnStatus.confirmed, VulnStatus.in_remediation, VulnStatus.accepted_risk, VulnStatus.false_positive)


def fingerprint(tool: str, key: str) -> str:
    return hashlib.sha256(f"{tool}|{key}".encode()).hexdigest()


def save_result(db: DbSession, job: ScanJob, res: AdapterResult) -> ScanResult:
    ref, digest = store_raw(job.organization_id, job.id, res.tool, res.raw)
    summary = {**res.summary, "findings": len(res.findings)}
    row = ScanResult(organization_id=job.organization_id, scan_job_id=job.id, tool=res.tool, tool_version=res.version,
                     raw_output_ref=ref, raw_output_sha256=digest, summary=summary, log=(res.log or None) and res.log[:4000])
    db.add(row)
    db.flush()
    seen: set[str] = set()
    now = utcnow()
    for f in res.findings[:MAX_FINDINGS]:
        fp = fingerprint(res.tool, f.key)
        if fp in seen:
            continue
        seen.add(fp)
        v = db.scalar(select(Vulnerability).where(Vulnerability.organization_id == job.organization_id,
                                                  Vulnerability.asset_id == job.asset_id, Vulnerability.fingerprint == fp))
        description = f.description + (f"\n\nRecommendation: {f.recommendation}" if f.recommendation else "")
        if v is None:
            v = Vulnerability(organization_id=job.organization_id, asset_id=job.asset_id, scan_result_id=row.id, title=f.title[:300],
                              description=description, cve_ids=f.cve_ids, cwe_id=f.cwe_id, severity=Severity(f.severity),
                              status=VulnStatus.open, verified=True, fingerprint=fp, first_seen_at=now, last_seen_at=now)
            db.add(v)
            db.flush()
        else:
            v.last_seen_at, v.scan_result_id, v.severity, v.description = now, row.id, Severity(f.severity), description
            if v.status == VulnStatus.resolved:           # it is back
                v.status, v.resolved_at = VulnStatus.open, None
        db.add(VulnerabilityEvidence(organization_id=job.organization_id, vulnerability_id=v.id, scan_result_id=row.id, kind="scanner_output",
                                     content=f.evidence[:MAX_EVIDENCE_CHARS], sha256=hashlib.sha256(f.evidence.encode()).hexdigest()))
    return row
