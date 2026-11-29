"""AI analysis endpoints. Disabled unless the platform AND the company have both opted in."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session as DbSession

from app.ai import analyzer, client
from app.audit.logger import record
from app.authz.deps import Principal, require
from app.core.runtime_config import get_secret, load_config
from app.core.security import utcnow
from app.db.session import get_db
from app.models.models import Asset, AuditLog, Organization, Vulnerability, VulnerabilityEvidence
from app.vulns.router import _get

router = APIRouter(tags=["ai-analysis"])


def availability(db: DbSession, org_id: uuid.UUID) -> tuple[bool, str, int]:
    cfg = load_config(db, "ai")
    if not cfg.enabled:
        return False, "AI analysis is not enabled on this platform. A Super Admin must enable it in system configuration.", 409
    if not cfg.api_key:
        return False, "AI analysis is enabled but no Gemini API key is configured. A Super Admin must add one in system configuration.", 503
    org = db.get(Organization, org_id)
    if not (org and (org.security_policy or {}).get("ai_analysis_enabled")):
        return False, "Your company has not enabled AI analysis. A Company Admin can turn it on in Settings.", 409
    return True, "Ready. Analyses are generated from scan evidence and are not verified.", 200


def _used_today(db: DbSession, org_id: uuid.UUID) -> int:
    start = utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    return db.scalar(select(func.count()).select_from(AuditLog).where(
        AuditLog.organization_id == org_id, AuditLog.action == "ai.analysis_completed", AuditLog.created_at >= start)) or 0


@router.get("/ai/status")
def ai_status(p: Principal = Depends(require("ai.analyze")), db: DbSession = Depends(get_db)):
    if p.is_platform:
        raise HTTPException(404, "Platform accounts do not belong to a company")
    ok, msg, _ = availability(db, p.org_id)
    quota = load_config(db, "ai").daily_org_quota
    used = _used_today(db, p.org_id)
    return {"available": ok and used < quota, "message": msg if used < quota or not ok else "The daily AI analysis limit for your company has been reached.",
            "label": analyzer.LABEL, "used_today": used, "daily_limit": quota}


@router.post("/vulnerabilities/{vid}/analyze")
def analyze(vid: uuid.UUID, force: bool = False, p: Principal = Depends(require("ai.analyze")), db: DbSession = Depends(get_db)):
    v = _get(db, p, vid)
    ok, msg, code = availability(db, v.organization_id)
    if not ok:
        raise HTTPException(code, msg)
    cfg = load_config(db, "ai")
    asset = db.get(Asset, v.asset_id)
    ev = [{"id": str(e.id), "kind": e.kind, "content": e.content, "sha256": e.sha256} for e in db.scalars(
        select(VulnerabilityEvidence).where(VulnerabilityEvidence.vulnerability_id == v.id).order_by(VulnerabilityEvidence.created_at))]
    finding = {"title": v.title, "severity": v.severity.value, "target": asset.target if asset else "", "cwe_id": v.cwe_id,
               "cve_ids": v.cve_ids, "description": v.description}
    prompt, used, digest = analyzer.build_input(finding, ev)
    if not used:
        raise HTTPException(422, "This finding has no scanner evidence to analyse")
    if v.ai_assessment and v.ai_assessment.get("input_sha256") == digest and not force:
        return {**v.ai_assessment, "cached": True}
    if _used_today(db, v.organization_id) >= cfg.daily_org_quota:
        record(db, "ai.analysis_rejected", actor_id=p.user.id, organization_id=v.organization_id, resource_type="vulnerability",
               resource_id=str(v.id), outcome="denied", ip=p.ip, detail={"reason": "daily_quota"})
        db.commit()
        raise HTTPException(429, "The daily AI analysis limit for your company has been reached")
    base = dict(actor_id=p.user.id, organization_id=v.organization_id, resource_type="vulnerability", resource_id=str(v.id), ip=p.ip)
    try:
        raw = client.generate(api_key=get_secret(db, "ai", "api_key"), model=cfg.model, system=analyzer.SYSTEM, user=prompt,
                              max_tokens=cfg.max_output_tokens)
        body = analyzer.validate(raw, prompt, used)
    except client.AIProviderError as e:
        record(db, "ai.analysis_failed", outcome="failure", detail={"reason": "provider"}, **base)
        db.commit()
        raise HTTPException(502, str(e)) from None
    except analyzer.AnalysisRejected as e:
        record(db, "ai.analysis_failed", outcome="failure", detail={"reason": "rejected"}, **base)
        db.commit()
        raise HTTPException(502, str(e)) from None
    v.ai_assessment = {"label": analyzer.LABEL, "verified": False, "model": cfg.model, "generated_at": utcnow().isoformat(),
                       "generated_by": str(p.user.id), "input_sha256": digest,
                       "evidence": [{"ref": u["ref"], "id": u["id"], "kind": u["kind"], "sha256": u["sha256"]} for u in used],
                       "scanner_severity": v.severity.value, **body}
    record(db, "ai.analysis_completed", detail={"dropped": body["dropped_statements"], "evidence_items": len(used)}, **base)
    db.commit()
    return {**v.ai_assessment, "cached": False}
