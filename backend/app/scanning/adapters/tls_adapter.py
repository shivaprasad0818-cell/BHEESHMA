"""TLS configuration audit with SSLyze: protocol versions, accepted ciphers and the certificate."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
from datetime import datetime, timezone
from urllib.parse import urlsplit

from app.scanning.base import AdapterError, AdapterResult, AdapterUnavailable, Finding, ScanContext, run_process

METHODS = ("tls_audit",)
TOOL = "sslyze"
MAX_IPS_PER_HOST = 4
PROTOCOLS = [("ssl_2_0_cipher_suites", "SSL 2.0", "high"), ("ssl_3_0_cipher_suites", "SSL 3.0", "high"),
             ("tls_1_0_cipher_suites", "TLS 1.0", "medium"), ("tls_1_1_cipher_suites", "TLS 1.1", "medium")]
WEAK_CIPHER_MARKERS = ("RC4", "3DES", "_DES_", "NULL", "EXPORT", "_MD5")


def availability(cfg) -> tuple[bool, str]:
    if not cfg.sslyze_enabled:
        return False, "SSLyze is disabled in System Configuration"
    if shutil.which("sslyze") is None:
        return False, "SSLyze is not installed on the worker"
    return True, "ready"


def _days_left(not_after: str, now: datetime) -> float:
    dt = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (dt - now).total_seconds() / 86400


def analyze(doc: dict, label: str, now: datetime | None = None) -> tuple[list[Finding], dict]:
    """Findings from one SSLyze server result. `label` is host:port as the user knows it."""
    now = now or datetime.now(timezone.utc)
    res = doc["server_scan_results"][0]
    if res.get("scan_status") != "COMPLETED" or not res.get("scan_result"):
        return [], {"label": label, "tls": False, "status": res.get("scan_status")}
    sr = res["scan_result"]
    out: list[Finding] = []
    supported: dict[str, bool] = {}
    for key, name, sev in PROTOCOLS:
        r = (sr.get(key) or {}).get("result")
        if not r:
            continue
        supported[name] = bool(r["is_tls_version_supported"])
        if r["is_tls_version_supported"]:
            ciphers = ", ".join(c["cipher_suite"]["name"] for c in r["accepted_cipher_suites"][:6])
            out.append(Finding(key=f"proto:{label}:{name}", title=f"{name} is enabled on {label}", severity=sev, location=label,
                               description=f"The server accepts {name} connections. {name} is deprecated and has known protocol weaknesses.",
                               evidence=f"sslyze: {name} supported, accepted ciphers include {ciphers}",
                               recommendation=f"Disable {name} and require TLS 1.2 or newer."))
    modern = any(((sr.get(k) or {}).get("result") or {}).get("is_tls_version_supported") for k in ("tls_1_2_cipher_suites", "tls_1_3_cipher_suites"))
    if not modern:
        out.append(Finding(key=f"proto:{label}:no-modern", title=f"{label} does not support TLS 1.2 or TLS 1.3", severity="high", location=label,
                           description="Neither TLS 1.2 nor TLS 1.3 was accepted by this endpoint.", evidence="sslyze: tls_1_2 and tls_1_3 not supported",
                           recommendation="Enable TLS 1.2 and TLS 1.3."))
    weak: set[str] = set()
    for k in ("ssl_3_0_cipher_suites", "tls_1_0_cipher_suites", "tls_1_1_cipher_suites", "tls_1_2_cipher_suites", "tls_1_3_cipher_suites"):
        for c in (((sr.get(k) or {}).get("result") or {}).get("accepted_cipher_suites") or []):
            if any(m in c["cipher_suite"]["name"] for m in WEAK_CIPHER_MARKERS):
                weak.add(c["cipher_suite"]["name"])
    if weak:
        out.append(Finding(key=f"cipher:{label}:weak", title=f"Weak cipher suites accepted on {label}", severity="medium", location=label,
                           description="The server accepts cipher suites built on algorithms that are considered broken or weak.",
                           evidence="sslyze accepted: " + ", ".join(sorted(weak)), recommendation="Remove these cipher suites from the server configuration."))
    cert_info = ((sr.get("certificate_info") or {}).get("result") or {})
    deps = cert_info.get("certificate_deployments") or []
    if deps:
        dep = deps[0]
        leaf = dep["received_certificate_chain"][0]
        subject = leaf["subject"]["rfc4514_string"]
        days = _days_left(leaf["not_valid_after"], now)
        if days <= 0:
            out.append(Finding(key=f"cert:{label}:expired", title=f"Certificate on {label} has expired", severity="high", location=label,
                               description="The certificate presented by the server is past its validity period; clients will reject the connection.",
                               evidence=f"sslyze: subject={subject} not_valid_after={leaf['not_valid_after']}", recommendation="Renew and install a new certificate."))
        elif days <= 30:
            out.append(Finding(key=f"cert:{label}:expiring", title=f"Certificate on {label} expires in {int(days)} days", severity="medium" if days <= 14 else "low",
                               location=label, description="The certificate is close to the end of its validity period.",
                               evidence=f"sslyze: subject={subject} not_valid_after={leaf['not_valid_after']}", recommendation="Renew the certificate before it expires."))
        results = dep.get("path_validation_results") or []
        if results and not any(r["was_validation_successful"] for r in results):
            err = next((r["validation_error"] for r in results if r.get("validation_error")), "validation failed")
            out.append(Finding(key=f"cert:{label}:untrusted", title=f"Certificate on {label} fails validation", severity="medium", location=label,
                               description="The certificate chain did not validate against any of the trust stores SSLyze checked "
                                           "(self-signed, wrong host name, missing intermediate or unknown issuer).",
                               evidence=f"sslyze: {err[:300]}", recommendation="Install a certificate from a trusted CA that matches the host name."))
        sig = ((leaf.get("signature_hash_algorithm") or {}).get("name") or "").lower()
        if sig in ("sha1", "md5"):
            out.append(Finding(key=f"cert:{label}:sig", title=f"Certificate on {label} is signed with {sig.upper()}", severity="medium", location=label,
                               description="The leaf certificate uses a weak signature hash.", evidence=f"sslyze: signature_hash_algorithm={sig}",
                               recommendation="Reissue the certificate with SHA-256 or stronger."))
        pk = leaf.get("public_key") or {}
        if pk.get("algorithm") == "RSAPublicKey" and (pk.get("key_size") or 4096) < 2048:
            out.append(Finding(key=f"cert:{label}:key", title=f"Certificate on {label} uses a {pk['key_size']}-bit RSA key", severity="medium", location=label,
                               description="RSA keys shorter than 2048 bits are considered weak.", evidence=f"sslyze: RSA key_size={pk['key_size']}",
                               recommendation="Reissue the certificate with at least a 2048-bit RSA key or an ECDSA key."))
    return out, {"label": label, "tls": True, "protocols": supported, "weak_ciphers": len(weak)}


def _ports(ctx: ScanContext, target: str) -> list[int]:
    if "://" in target:
        u = urlsplit(target)
        return [u.port or (443 if u.scheme == "https" else 80)]
    return [int(p) for p in (ctx.params.get("tls_ports") or [443])]


def run(ctx: ScanContext) -> AdapterResult:
    exe = shutil.which("sslyze")
    findings: list[Finding] = []
    raws: list[str] = []
    endpoints: list[dict] = []
    version = None
    seen: set[tuple] = set()
    for target in ctx.targets:
        host = (urlsplit(target).hostname if "://" in target else target).lower()
        if "/" in host:
            continue                    # networks are for port scans; TLS audits need an endpoint
        for ip in ctx.ips.get(host, [])[:MAX_IPS_PER_HOST]:
            for port in _ports(ctx, target):
                if (host, ip, port) in seen:
                    continue
                seen.add((host, ip, port))
                ctx.check()
                with tempfile.TemporaryDirectory() as d:
                    out_file = os.path.join(d, "out.json")
                    args = [exe, "--certinfo", "--sslv2", "--sslv3", "--tlsv1", "--tlsv1_1", "--tlsv1_2", "--tlsv1_3", "--mozilla_config", "disable",
                            "--json_out", out_file, "--quiet", "--slow_connection"]
                    if host != ip:
                        args += ["--sni", host]
                    code, _, err = run_process(args + [f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"], ctx)
                    if not os.path.exists(out_file):
                        raise AdapterError(f"SSLyze produced no output (exit {code}): {err.strip()[:300]}")
                    raw = open(out_file, encoding="utf-8").read()
                doc = json.loads(raw)
                version = doc.get("sslyze_version", version)
                label = f"{host}:{port}" if host == ip else f"{host}:{port} ({ip})"
                f, info = analyze(doc, label)
                findings += f
                endpoints.append(info)
                raws.append(raw)
    if not endpoints:
        raise AdapterError("No TLS endpoints to audit")
    return AdapterResult(tool=TOOL, version=version, findings=findings, raw="\n".join(raws), summary={"endpoints": endpoints})
