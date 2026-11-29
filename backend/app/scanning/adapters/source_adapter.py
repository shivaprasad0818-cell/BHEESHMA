"""Static analysis of an uploaded source archive with Bandit (Python) and Semgrep (bundled offline rules)."""
from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path

from app.scanning.base import AdapterError, AdapterResult, AdapterUnavailable, Finding, ScanContext, run_process

METHODS = ("static_analysis",)
TOOL = "static_analysis"
RULES = Path(__file__).resolve().parents[1] / "rules" / "semgrep-basic.yml"
SECRET_TESTS = {"B105", "B106", "B107"}
_QUOTED = re.compile(r"""(["'])(?:(?!\1).)*\1""")
BANDIT_SEV = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
SEMGREP_SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
LOWER = {"high": "medium", "medium": "low", "low": "info", "info": "info"}


def availability(cfg) -> tuple[bool, str]:
    have = [n for n, on in (("bandit", cfg.bandit_enabled), ("semgrep", cfg.semgrep_enabled)) if on and shutil.which(n)]
    if not have:
        return False, "Neither Bandit nor Semgrep is both enabled and installed on the worker"
    return True, "ready (" + ", ".join(have) + ")"


_SECRETISH = re.compile(r"(pass(word|wd)?|pwd|secret|token|api[_-]?key|private[_-]?key|credential|auth)", re.I)


def _redact(code: str, everything: bool = False) -> str:
    """Mask quoted values on secret-looking lines (or on every line). Snippets include neighbouring lines, so this applies to all of them."""
    return "\n".join(_QUOTED.sub('"***"', ln) if everything or _SECRETISH.search(ln) else ln for ln in code.splitlines())


def parse_bandit(doc: dict, root: str) -> list[Finding]:
    out = []
    for r in doc.get("results", []):
        rel = os.path.relpath(r["filename"], root)
        sev = BANDIT_SEV.get(r["issue_severity"], "low")
        if r.get("issue_confidence") == "LOW":
            sev = LOWER[sev]
        code = _redact(r.get("code", ""), everything=r["test_id"] in SECRET_TESTS)  # never copy a hard-coded secret into evidence
        cwe = r.get("issue_cwe") or {}
        loc = f"{rel}:{r['line_number']}"
        out.append(Finding(key=f"bandit:{r['test_id']}:{loc}", title=f"{r['test_name']} ({r['test_id']}) in {loc}", severity=sev, location=loc,
                           description=r["issue_text"], cwe_id=f"CWE-{cwe['id']}" if cwe.get("id") else None,
                           evidence=f"Bandit {r['test_id']} severity={r['issue_severity']} confidence={r['issue_confidence']} at {loc}\n{code}".strip()[:4000],
                           recommendation=r.get("more_info")))
    return out


def parse_semgrep(doc: dict, root: str) -> list[Finding]:
    out = []
    for r in doc.get("results", []):
        rel = os.path.relpath(os.path.join(root, r["path"]) if not os.path.isabs(r["path"]) else r["path"], root)
        line = r["start"]["line"]
        loc = f"{rel}:{line}"
        try:
            snippet = Path(root, rel).read_text(errors="replace").splitlines()[line - 1].strip()[:300]
            snippet = _redact(snippet)
        except (OSError, IndexError):
            snippet = ""
        extra = r["extra"]
        cwe = next(iter((extra.get("metadata") or {}).get("cwe") or []), None)
        out.append(Finding(key=f"semgrep:{r['check_id']}:{loc}", title=f"{r['check_id'].split('.')[-1]} in {loc}", severity=SEMGREP_SEV.get(extra.get("severity"), "low"),
                           location=loc, description=extra["message"], cwe_id=cwe.split(":")[0] if cwe else None,
                           evidence=f"Semgrep rule {r['check_id']} at {loc}\n{snippet}".strip()))
    return out


def run(ctx: ScanContext) -> AdapterResult:
    root = ctx.params.get("source_dir")
    if not root or not os.path.isdir(root):
        raise AdapterError("No source archive was provided for static analysis")
    cfg = ctx.settings
    findings: list[Finding] = []
    raws, logs, tools, versions = [], [], [], []
    has_py = any(True for _ in Path(root).rglob("*.py"))
    if cfg.get("bandit_enabled", True) and shutil.which("bandit") and has_py:
        code, out, err = run_process([shutil.which("bandit"), "-r", root, "-f", "json", "-q"], ctx)
        if code not in (0, 1) or not out.strip():
            raise AdapterError(f"Bandit failed (exit {code}): {err.strip()[:300]}")
        doc = json.loads(out)
        findings += parse_bandit(doc, root); raws.append(out); tools.append("bandit")
    if cfg.get("semgrep_enabled", True) and shutil.which("semgrep"):
        code, out, err = run_process([shutil.which("semgrep"), "--config", str(RULES), "--json", "--metrics=off", "--disable-version-check", "--quiet",
                                      "--timeout", "30", "--max-target-bytes", "1000000", root], ctx)
        if code not in (0, 1) or not out.strip():
            raise AdapterError(f"Semgrep failed (exit {code}): {err.strip()[:300]}")
        doc = json.loads(out)
        findings += parse_semgrep(doc, root); raws.append(out); tools.append("semgrep"); versions.append(f"semgrep {doc.get('version', '')}".strip())
    if not tools:
        raise AdapterUnavailable("No static analyser could run: Bandit needs Python files, Semgrep must be installed and enabled")
    return AdapterResult(tool=TOOL, version=", ".join(versions) or None, findings=findings, raw="\n".join(raws),
                         summary={"analyzers": tools, "python_files": has_py}, log="\n".join(logs))
