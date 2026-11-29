"""Closed allowlist of non-destructive scan methods.

Nothing outside this list can be authorized, configured or executed. There is
deliberately no exploitation, denial-of-service, credential-attack or
persistence method.
"""
SAFE_SCAN_METHODS: tuple[str, ...] = (
    "dns_enumeration",
    "subdomain_discovery",
    "tech_fingerprinting",
    "port_scan",
    "service_detection",
    "os_fingerprint",
    "web_baseline",      # passive ZAP spider + passive rules
    "web_active_safe",   # ZAP active rules limited to non-destructive checks
    "tls_audit",
    "static_analysis",
    "dependency_check",
)

MAX_REQUESTS_PER_SECOND = 50
