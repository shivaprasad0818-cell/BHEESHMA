"""Report snapshot (data only) and renderers. Reports contain only stored findings and evidence; nothing is generated or inferred here.
The snapshot is frozen at creation and hashed; HTML, PDF and CSV are rendered from it on download, with the current workflow status."""
from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import os
from pathlib import Path

from sqlalchemy import or_, select
from sqlalchemy.orm import Session as DbSession

from app.core.config import get_settings
from app.core.security import utcnow
from app.models.models import (Asset, Organization, ScanJob, ScanResult, Severity, User, VulnStatus, Vulnerability, VulnerabilityEvidence)

REVIEWED = (VulnStatus.confirmed, VulnStatus.in_remediation, VulnStatus.resolved, VulnStatus.accepted_risk)
SEV_ORDER = ["critical", "high", "medium", "low", "info"]
EVIDENCE_CHARS = 1500
MAX_FINDINGS = 500
AI_NOTE = "AI-generated, not verified"


def report_dir() -> Path:
    d = Path(os.environ.get("REPORT_DIR") or (Path(__file__).resolve().parents[2] / "data" / "reports"))
    d.mkdir(parents=True, exist_ok=True)
    return d


def snapshot(db: DbSession, org: Organization, actor: User, title: str, scan_job_id, asset_id, include_unreviewed: bool) -> dict:
    stmt = select(Vulnerability).where(Vulnerability.organization_id == org.id, Vulnerability.status != VulnStatus.false_positive)
    job = None
    if scan_job_id:
        job = db.get(ScanJob, scan_job_id)
        res = select(ScanResult.id).where(ScanResult.scan_job_id == scan_job_id, ScanResult.organization_id == org.id)
        ev = select(VulnerabilityEvidence.vulnerability_id).where(VulnerabilityEvidence.scan_result_id.in_(res))
        stmt = stmt.where(or_(Vulnerability.scan_result_id.in_(res), Vulnerability.id.in_(ev)))
    if asset_id:
        stmt = stmt.where(Vulnerability.asset_id == asset_id)
    if not include_unreviewed:
        stmt = stmt.where(Vulnerability.status.in_(REVIEWED))
    rows = list(db.scalars(stmt.limit(MAX_FINDINGS)))
    rows.sort(key=lambda v: (SEV_ORDER.index(v.severity.value), v.title))
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.id.in_({v.asset_id for v in rows})))} if rows else {}
    findings = []
    for v in rows:
        ev = list(db.scalars(select(VulnerabilityEvidence).where(VulnerabilityEvidence.vulnerability_id == v.id, VulnerabilityEvidence.kind != "note")
                             .order_by(VulnerabilityEvidence.created_at).limit(5)))
        a = assets.get(v.asset_id)
        ai = v.ai_assessment
        findings.append({
            "id": str(v.id), "title": v.title, "severity": v.severity.value, "status": v.status.value,
            "reviewed": v.status in REVIEWED, "asset": a.name if a else "", "target": a.target if a else "", "cwe_id": v.cwe_id,
            "cve_ids": v.cve_ids or [], "description": v.description, "first_seen": v.first_seen_at.isoformat() if v.first_seen_at else None,
            "evidence": [{"kind": e.kind, "sha256": e.sha256, "excerpt": (e.content or "")[:EVIDENCE_CHARS]} for e in ev],
            "ai": {"label": AI_NOTE, "model": ai.get("model"), "generated_at": ai.get("generated_at"), "summary": [s["text"] for s in ai.get("summary", [])],
                   "remediation": [r["text"] for r in ai.get("remediation", [])]} if ai else None,
        })
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER}
    return {"title": title, "organization": org.name, "generated_at": utcnow().isoformat(), "generated_by": actor.full_name or actor.email,
            "scope": {"scan_job": str(job.id) if job else None, "scan_methods": job.methods if job else None,
                      "scan_finished": job.finished_at.isoformat() if job and job.finished_at else None,
                      "assets": sorted({f"{f['asset']} ({f['target']})" for f in findings})},
            "include_unreviewed": include_unreviewed, "counts": counts, "total": len(findings), "truncated": len(rows) >= MAX_FINDINGS, "findings": findings}


def dumps(snap: dict) -> bytes:
    return json.dumps(snap, sort_keys=True, separators=(",", ":")).encode()


def save(org_id, report_id, snap: dict) -> tuple[str, str, str | None]:
    """(reference, sha256, inline_json). With REPORT_STORAGE=db the snapshot is returned for storage in the database row."""
    data = dumps(snap)
    if get_settings().report_storage == "db":
        return "db", hashlib.sha256(data).hexdigest(), data.decode()
    rel = Path(str(org_id)) / f"{report_id}.json"
    full = report_dir() / rel
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_bytes(data)
    os.chmod(full, 0o600)
    return str(rel), hashlib.sha256(data).hexdigest(), None


class IntegrityError(RuntimeError):
    pass


def load(ref: str | None, sha256: str | None, inline: str | None = None) -> dict:
    if not ref or not sha256:
        raise IntegrityError("This report has no stored content")
    if ref == "db":
        data = (inline or "").encode()
        if not data or hashlib.sha256(data).hexdigest() != sha256:
            raise IntegrityError("The stored report content failed its integrity check")
        return json.loads(data)
    full = (report_dir() / ref).resolve()
    if report_dir().resolve() not in full.parents:
        raise IntegrityError("Invalid report reference")
    try:
        data = full.read_bytes()
    except OSError:
        raise IntegrityError("The stored report content is missing") from None
    if hashlib.sha256(data).hexdigest() != sha256:
        raise IntegrityError("The stored report content failed its integrity check")
    return json.loads(data)


def _banner(status: str) -> str:
    return "Released" if status == "released" else f"{status.title()} - not released to the client"


def _cell(x) -> str:
    s = "" if x is None else str(x)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s       # CSV/formula injection


def to_csv(snap: dict, status: str) -> bytes:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["report", snap["title"], "status", status, "generated_at", snap["generated_at"]])
    w.writerow(["severity", "status", "reviewed", "title", "asset", "target", "cwe", "cves", "first_seen", "description", "ai_summary_not_verified"])
    for f in snap["findings"]:
        w.writerow([_cell(x) for x in (f["severity"], f["status"], "yes" if f["reviewed"] else "no", f["title"], f["asset"], f["target"], f["cwe_id"],
                                       " ".join(f["cve_ids"]), f["first_seen"], f["description"], " ".join(f["ai"]["summary"]) if f["ai"] else "")])
    return out.getvalue().encode("utf-8")


def to_html(snap: dict, status: str) -> bytes:
    e = html.escape
    parts = [f"<!doctype html><html lang='en'><meta charset='utf-8'><title>{e(snap['title'])}</title>",
             "<style>body{font:14px/1.5 system-ui,sans-serif;max-width:900px;margin:2em auto;padding:0 1em;color:#111}"
             ".b{padding:.6em 1em;background:#f3f4f6;border-left:4px solid #6b7280;margin:1em 0}.s{display:inline-block;padding:0 .5em;border-radius:3px;color:#fff;font-size:12px}"
             ".critical{background:#991b1b}.high{background:#c2410c}.medium{background:#a16207}.low{background:#1d4ed8}.info{background:#4b5563}"
             "pre{background:#f6f8fa;padding:.6em;overflow:auto;white-space:pre-wrap}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 10px}</style>",
             f"<h1>{e(snap['title'])}</h1><div class='b'><strong>Status: {e(_banner(status))}</strong></div>",
             f"<p>{e(snap['organization'])} · generated {e(snap['generated_at'])} by {e(snap['generated_by'])}</p>",
             "<div class='b'>Findings are reported by automated scanners and linked to evidence. "
             + ("Includes findings not yet reviewed by a person." if snap["include_unreviewed"] else "Includes only findings reviewed by a person.") + "</div>",
             "<h2>Summary</h2><table><tr>" + "".join(f"<th>{s.title()}</th>" for s in SEV_ORDER) + "</tr><tr>" + "".join(f"<td>{snap['counts'][s]}</td>" for s in SEV_ORDER) + "</tr></table>",
             f"<p>Assets in scope: {e(', '.join(snap['scope']['assets']) or 'none')}</p>"]
    if snap.get("truncated"):
        parts.append("<p><strong>Note: the list was truncated.</strong></p>")
    parts.append("<h2>Findings</h2>")
    for i, f in enumerate(snap["findings"], 1):
        parts.append(f"<h3>{i}. {e(f['title'])} <span class='s {e(f['severity'])}'>{e(f['severity'])}</span></h3>"
                     f"<p>{e(f['asset'])} · {e(f['target'])} · triage: {e(f['status'].replace('_', ' '))}{'' if f['reviewed'] else ' (not reviewed)'}"
                     f"{' · ' + e(f['cwe_id']) if f['cwe_id'] else ''}{' · ' + e(', '.join(f['cve_ids'])) if f['cve_ids'] else ''}</p><p>{e(f['description'])}</p>")
        for ev in f["evidence"]:
            parts.append(f"<p><em>Evidence ({e(ev['kind'])}{', sha256 ' + e(ev['sha256'][:12]) if ev['sha256'] else ''})</em></p><pre>{e(ev['excerpt'])}</pre>")
        if f["ai"]:
            parts.append(f"<div class='b'><strong>{e(AI_NOTE)}</strong> ({e(str(f['ai']['model']))}). " + e(" ".join(f["ai"]["summary"]))
                         + ("<br>Suggested remediation: " + e(" ".join(f["ai"]["remediation"])) if f["ai"]["remediation"] else "") + "</div>")
    return "".join(parts).encode("utf-8")


def to_pdf(snap: dict, status: str) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle
    e = html.escape
    st = getSampleStyleSheet()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm, bottomMargin=18 * mm, title=snap["title"][:200], author="BHEESHMA")
    P = lambda t, s="BodyText": Paragraph(t, st[s])
    story = [P(e(snap["title"]), "Title"), P(f"<b>Status: {e(_banner(status))}</b>"),
             P(f"{e(snap['organization'])} - generated {e(snap['generated_at'][:19])} UTC by {e(snap['generated_by'])}"),
             P("Findings are reported by automated scanners and linked to evidence. " + ("Includes findings not yet reviewed by a person." if snap["include_unreviewed"] else "Includes only findings reviewed by a person.")),
             Spacer(1, 6)]
    t = Table([[s.title() for s in SEV_ORDER], [snap["counts"][s] for s in SEV_ORDER]])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), .5, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.whitesmoke)]))
    story += [t, Spacer(1, 6), P("Assets in scope: " + e(", ".join(snap["scope"]["assets"]) or "none"))]
    if snap.get("truncated"):
        story.append(P("<b>Note: the list was truncated.</b>"))
    story.append(P("Findings", "Heading2"))
    for i, f in enumerate(snap["findings"], 1):
        story += [P(f"{i}. {e(f['title'])} [{e(f['severity'].upper())}]", "Heading3"),
                  P(f"{e(f['asset'])} - {e(f['target'])} - triage: {e(f['status'].replace('_', ' '))}{'' if f['reviewed'] else ' (not reviewed)'}"
                    f"{' - ' + e(f['cwe_id']) if f['cwe_id'] else ''}{' - ' + e(', '.join(f['cve_ids'])) if f['cve_ids'] else ''}"), P(e(f["description"]).replace("\n", "<br/>"))]
        for ev in f["evidence"]:
            story += [P(f"<i>Evidence ({e(ev['kind'])})</i>"), Preformatted(ev["excerpt"][:1200], st["Code"])]
        if f["ai"]:
            story.append(P(f"<b>{AI_NOTE}</b> ({e(str(f['ai']['model']))}): " + e(" ".join(f["ai"]["summary"]))
                           + (" Suggested remediation: " + e(" ".join(f["ai"]["remediation"])) if f["ai"]["remediation"] else "")))
    def foot(c, d):
        c.setFont("Helvetica", 8); c.drawString(18 * mm, 10 * mm, f"BHEESHMA - {_banner(status)} - page {d.page}")
    doc.build(story, onFirstPage=foot, onLaterPages=foot)
    return buf.getvalue()


RENDER = {"html": (to_html, "text/html; charset=utf-8"), "pdf": (to_pdf, "application/pdf"), "csv": (to_csv, "text/csv; charset=utf-8")}
