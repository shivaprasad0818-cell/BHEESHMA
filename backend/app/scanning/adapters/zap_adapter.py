"""Web application baseline with OWASP ZAP over its REST API: spider plus passive rules only.

ZAP is a single shared service, so the runner never lets two web scans overlap and this adapter removes its
context and session data afterwards so one company's URLs and alerts never remain visible to the next job.
"""
from __future__ import annotations

import re
import time
from urllib.parse import urlsplit

import httpx

from app.scanning.base import AdapterError, AdapterResult, AdapterUnavailable, Finding, ScanContext

METHODS = ("web_baseline",)
TOOL = "zap"
RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}
MAX_ALERTS = 500


def availability(cfg) -> tuple[bool, str]:
    if not cfg.zap_enabled:
        return False, "ZAP is disabled in System Configuration"
    if not cfg.zap_url:
        return False, "Set the ZAP URL in System Configuration to enable web application scanning"
    return True, "configured (reachability is checked when a scan starts)"


class Zap:
    def __init__(self, url: str, key: str | None, transport: httpx.BaseTransport | None = None):
        self.c = httpx.Client(base_url=url.rstrip("/"), timeout=30, transport=transport)
        self.key = key

    def call(self, path: str, **params):
        if self.key:
            params["apikey"] = self.key
        try:
            r = self.c.get(f"/JSON/{path}/", params={k: v for k, v in params.items() if v is not None})
            r.raise_for_status()
            return r.json()
        except httpx.HTTPError as e:
            raise AdapterError(f"ZAP request {path} failed: {e.__class__.__name__}") from None
        except ValueError:
            raise AdapterError(f"ZAP returned an unexpected response for {path}") from None


def map_alerts(alerts: list[dict]) -> list[Finding]:
    out, seen = [], set()
    for a in alerts[:MAX_ALERTS]:
        if a.get("confidence") == "False Positive":
            continue
        path = urlsplit(a.get("url", "")).path
        key = f"zap:{a.get('pluginId')}:{a.get('method', 'GET')}:{a.get('url')}:{a.get('param', '')}"
        if key in seen:
            continue
        seen.add(key)
        cwe = a.get("cweid")
        out.append(Finding(
            key=key, title=f"{a.get('alert') or a.get('name')} at {path or '/'}", severity=RISK.get(str(a.get("riskcode")), "info"), location=a.get("url", ""),
            description=(a.get("description") or "").strip()[:3000], cwe_id=f"CWE-{cwe}" if cwe not in (None, "", "-1", "0") else None,
            evidence=(f"ZAP alert '{a.get('alert') or a.get('name')}' (plugin {a.get('pluginId')}, risk {a.get('risk')}, confidence {a.get('confidence')}) "
                      f"at {a.get('method', 'GET')} {a.get('url')} param={a.get('param') or '-'} evidence={str(a.get('evidence') or '-')[:500]}"),
            recommendation=(a.get("solution") or "").strip()[:2000] or None))
    return out


def run(ctx: ScanContext, transport: httpx.BaseTransport | None = None) -> AdapterResult:
    url, key = ctx.settings.get("zap_url"), ctx.settings.get("zap_api_key")
    if not url:
        raise AdapterUnavailable("ZAP URL is not configured")
    z = Zap(url, key, transport)
    try:
        version = z.call("core/view/version").get("version")
    except AdapterError:
        raise AdapterUnavailable("ZAP is not reachable at the configured URL") from None
    urls = [t if "://" in t else f"https://{t}/" for t in ctx.targets if "/" not in t or "://" in t]
    if not urls:
        raise AdapterError("web_baseline needs a web URL or host name target")
    findings: list[Finding] = []
    raws: list[str] = []
    ctx_name = f"bheeshma-{int(time.time() * 1000)}"
    z.call("context/action/newContext", contextName=ctx_name)
    try:
        z.call("spider/action/setOptionThreadCount", Integer=1)          # one worker thread keeps the request rate low
        z.call("spider/action/setOptionMaxDuration", Integer=max(1, int(ctx.remaining() // 60)))
        for u in urls:
            p = urlsplit(u)
            z.call("context/action/includeInContext", contextName=ctx_name, regex="^" + re.escape(f"{p.scheme}://{p.netloc}/") + ".*")
            sid = z.call("spider/action/scan", url=u, contextName=ctx_name, maxChildren=50, recurse="true", subtreeOnly="true")["scan"]
            while True:
                ctx.check()
                if int(z.call("spider/view/status", scanId=sid)["status"]) >= 100:
                    break
                time.sleep(2)
            while int(z.call("pscan/view/recordsToScan")["recordsToScan"]) > 0:
                ctx.check()
                time.sleep(2)
            alerts = z.call("alert/view/alerts", baseurl=f"{p.scheme}://{p.netloc}", start=0, count=MAX_ALERTS)["alerts"]
            raws.append(str(alerts))
            findings += map_alerts(alerts)
    finally:
        for name, kw in (("context/action/removeContext", {"contextName": ctx_name}), ("alert/action/deleteAllAlerts", {}), ("core/action/newSession", {"name": "", "overwrite": "true"})):
            try:
                z.call(name, **kw)
            except AdapterError:
                pass
    return AdapterResult(tool=TOOL, version=version, findings=findings, raw="\n".join(raws), summary={"urls": urls, "alerts": len(findings), "mode": "spider + passive rules"})
