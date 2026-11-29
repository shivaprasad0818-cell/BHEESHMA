"""Which adapter serves which scan method, and whether it can run right now."""
from __future__ import annotations

from app.core.config import get_settings
from app.core.runtime_config import load_config
from app.workers import heartbeat
from app.scanning.adapters import dns_adapter, http_adapter, nmap_adapter, source_adapter, tls_adapter, zap_adapter

ADAPTERS = (nmap_adapter, tls_adapter, dns_adapter, http_adapter, zap_adapter, source_adapter)
METHOD_ADAPTER = {m: a for a in ADAPTERS for m in a.METHODS}
MODULE = {"dns_enumeration": "recon", "subdomain_discovery": "recon", "tech_fingerprinting": "recon", "port_scan": "network",
          "service_detection": "network", "os_fingerprint": "network", "tls_audit": "tls", "web_baseline": "web", "static_analysis": "source"}
UNIMPLEMENTED = {
    "web_active_safe": "Active web testing is not part of this release; only passive baseline scanning is offered",
    "dependency_check": "Dependency analysis is not part of this release",
}


def capabilities(db) -> dict[str, dict]:
    out = _remote_capabilities() if get_settings().scan_worker_mode == "remote" else _local_capabilities(db)
    if not get_settings().uploads_enabled and "static_analysis" in out:
        out["static_analysis"] = {**out["static_analysis"], "available": False,
                                  "reason": "Source-code uploads are disabled on this deployment (the API and the scan worker do not share storage)"}
    return out


def _remote_capabilities() -> dict[str, dict]:
    """The API does not run scan tools itself; it reports what the scan worker last published."""
    caps = heartbeat.read_caps()
    if caps:
        return caps
    why = "No scan worker is online (or Redis is unreachable). Start a worker connected to the same database and Redis."
    out = {m: {"available": False, "reason": why, "tool": a.TOOL, "module": MODULE[m]} for m, a in METHOD_ADAPTER.items()}
    for m, w in UNIMPLEMENTED.items():
        out[m] = {"available": False, "reason": w, "tool": None, "module": None}
    return out


def _local_capabilities(db) -> dict[str, dict]:
    cfg = load_config(db, "scanner")
    out: dict[str, dict] = {}
    for method, adapter in METHOD_ADAPTER.items():
        ok, why = adapter.availability(cfg)
        if ok and method == "os_fingerprint" and not nmap_adapter.os_detection_possible():
            ok, why = False, "OS fingerprinting needs a worker with raw-socket privileges (root or CAP_NET_RAW)"
        out[method] = {"available": ok, "reason": why, "tool": adapter.TOOL, "module": MODULE[method]}
    for method, why in UNIMPLEMENTED.items():
        out[method] = {"available": False, "reason": why, "tool": None, "module": None}
    return out
