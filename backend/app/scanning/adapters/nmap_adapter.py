"""Port, service and OS detection with Nmap (TCP connect scan only; no NSE scripts, no exploitation)."""
from __future__ import annotations

import ipaddress
import os
import shutil

from defusedxml import ElementTree as ET

from app.scanning.base import AdapterError, AdapterResult, AdapterUnavailable, Finding, ScanContext, run_process

METHODS = ("port_scan", "service_detection", "os_fingerprint")
TOOL = "nmap"

# Services that are commonly not meant to be reachable from the internet. This is a rule, not a vulnerability
# claim, and the finding text says so.
EXPOSURE = {
    21: ("FTP", "medium"), 23: ("Telnet", "high"), 69: ("TFTP", "medium"), 135: ("MS-RPC", "medium"), 139: ("NetBIOS", "medium"),
    445: ("SMB", "medium"), 1433: ("Microsoft SQL Server", "medium"), 1521: ("Oracle database", "medium"), 2375: ("Docker API", "high"),
    3306: ("MySQL", "medium"), 3389: ("RDP", "medium"), 5432: ("PostgreSQL", "medium"), 5900: ("VNC", "medium"),
    6379: ("Redis", "medium"), 9200: ("Elasticsearch", "medium"), 11211: ("Memcached", "medium"), 27017: ("MongoDB", "medium"),
}


def availability(cfg) -> tuple[bool, str]:
    if not cfg.nmap_enabled:
        return False, "Nmap is disabled in System Configuration"
    if shutil.which("nmap") is None:
        return False, "Nmap is not installed on the worker"
    return True, "ready"


def os_detection_possible() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def build_args(ctx: ScanContext, targets: list[str]) -> list[str]:
    args = [shutil.which("nmap") or "nmap", "-oX", "-", "-sT", "-Pn", "-n", "--open", "-T3", "--max-retries", "2",
            "--max-rate", str(max(1, ctx.rps)), "--host-timeout", f"{int(ctx.remaining())}s"]
    ports = ctx.params.get("ports")
    args += ["-p", ports] if ports else ["--top-ports", "1000"]
    if "service_detection" in ctx.methods:
        args += ["-sV", "--version-intensity", "2"]
    if "os_fingerprint" in ctx.methods:
        args += ["-O", "--osscan-limit"]
    # Targets were validated as IPs or networks by the guard; "--" stops them being read as options.
    for t in targets:
        ipaddress.ip_network(t, strict=True)
    return args + ["--"] + targets


def parse(xml_text: str) -> tuple[list[Finding], dict]:
    root = ET.fromstring(xml_text)
    findings: list[Finding] = []
    hosts_up = 0
    open_total = 0
    for host in root.findall("host"):
        st = host.find("status")
        if st is None or st.get("state") != "up":
            continue
        hosts_up += 1
        addr = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), "unknown")
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            open_total += 1
            proto, num = port.get("protocol"), int(port.get("portid"))
            svc = port.find("service")
            name = svc.get("name", "unknown") if svc is not None else "unknown"
            product = " ".join(x for x in (svc.get("product"), svc.get("version"), svc.get("extrainfo")) if x) if svc is not None else ""
            banner = f"{name}{' (' + product + ')' if product else ''}"
            loc = f"{addr}:{num}/{proto}"
            evidence = f"nmap: {loc} state=open reason={state.get('reason')} service={banner}"
            if num in EXPOSURE:
                label, sev = EXPOSURE[num]
                findings.append(Finding(
                    key=f"exposed:{loc}", title=f"{label} service reachable on {loc}", severity=sev, location=loc, evidence=evidence,
                    description=(f"Nmap found port {num}/{proto} open, answering as {banner}. {label} is commonly kept off public networks. "
                                 "This is a rule-based exposure finding, not a confirmed vulnerability: check whether this exposure is intended."),
                    recommendation="Restrict the port with a firewall or VPN, or confirm the exposure is intentional and the service is hardened."))
            else:
                findings.append(Finding(key=f"open:{loc}", title=f"Open port {loc} ({name})", severity="info", location=loc, evidence=evidence,
                                        description=f"Nmap found port {num}/{proto} open, answering as {banner}."))
        for m in host.findall("./os/osmatch")[:1]:
            findings.append(Finding(key=f"os:{addr}", title=f"Operating system guess for {addr}: {m.get('name')}", severity="info", location=addr,
                                    evidence=f"nmap osmatch: {m.get('name')} accuracy={m.get('accuracy')}%",
                                    description="Nmap's best guess from network fingerprints; accuracy is probabilistic."))
    fin = root.find("./runstats/finished")
    return findings, {"hosts_up": hosts_up, "open_ports": open_total, "elapsed_seconds": float(fin.get("elapsed")) if fin is not None and fin.get("elapsed") else None,
                      "nmap_version": root.get("version")}


def run(ctx: ScanContext) -> AdapterResult:
    if "os_fingerprint" in ctx.methods and not os_detection_possible():
        raise AdapterUnavailable("OS fingerprinting needs a worker running with raw-socket privileges (root or CAP_NET_RAW)")
    targets: list[str] = []
    for t in ctx.targets:
        h = t.split("://")[-1].split("/")[0] if "://" in t else t
        if "/" in h and ":" not in h.split("/")[0]:
            targets.append(h)           # network
            continue
        targets += ctx.ips.get(h.lower(), [])
    targets = sorted(set(targets))
    if not targets:
        raise AdapterError("No scannable addresses for this scan")
    code, out, err = run_process(build_args(ctx, targets), ctx)
    if code != 0 or "<nmaprun" not in out:
        raise AdapterError(f"Nmap exited with status {code}: {err.strip()[:300]}")
    findings, summary = parse(out)
    return AdapterResult(tool=TOOL, version=summary.pop("nmap_version", None), findings=findings, raw=out, summary=summary, log=err.strip()[:2000])
