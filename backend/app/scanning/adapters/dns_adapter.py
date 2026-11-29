"""DNS enumeration and subdomain discovery using ordinary DNS queries, rate limited to the authorized speed."""
from __future__ import annotations

import ipaddress
import secrets
from urllib.parse import urlsplit

import dns.exception
import dns.resolver

from app.scanning.base import AdapterError, AdapterResult, Finding, ScanContext

METHODS = ("dns_enumeration", "subdomain_discovery")
TOOL = "dns"
RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "SOA")
WORDLIST = ("www mail smtp imap pop webmail ftp vpn remote api app apps dev test staging stage qa uat demo portal admin intranet extranet "
            "git gitlab jenkins ci cdn static assets img media blog shop store support help docs status monitor grafana kibana db sql "
            "ns1 ns2 mx1 mx2 autodiscover owa login sso auth beta old new secure").split()


def availability(cfg) -> tuple[bool, str]:
    return True, "ready"          # uses the system resolver; no external tool


def _resolver(ctx: ScanContext) -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    r.lifetime = r.timeout = 4.0
    return r


def _query(r, ctx: ScanContext, name: str, rtype: str) -> list[str]:
    ctx.check()
    ctx.limiter.wait()
    try:
        return [x.to_text() for x in r.resolve(name, rtype)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.DNSException:
        return []


def _hosts(ctx: ScanContext) -> list[str]:
    out = []
    for t in ctx.targets:
        h = (urlsplit(t).hostname if "://" in t else t).lower()
        try:
            ipaddress.ip_network(h, strict=False)
        except ValueError:
            if h not in out:
                out.append(h)
    return out


def enumerate_host(r, ctx: ScanContext, host: str) -> list[Finding]:
    records: dict[str, list[str]] = {t: _query(r, ctx, host, t) for t in RECORD_TYPES}
    found = {k: v for k, v in records.items() if v}
    out: list[Finding] = []
    if found:
        evidence = "\n".join(f"{host} {t} {v}" for t, vals in found.items() for v in vals)
        out.append(Finding(key=f"records:{host}", title=f"DNS records for {host}", severity="info", location=host, evidence=evidence[:8000],
                           description=f"{sum(len(v) for v in found.values())} DNS records across {', '.join(found)}."))
    if records["MX"]:
        txt = " ".join(records["TXT"]).lower()
        if "v=spf1" not in txt:
            out.append(Finding(key=f"spf:{host}", title=f"No SPF record for {host}", severity="low", location=host,
                               evidence=f"{host} has MX records {records['MX']} but no TXT record beginning v=spf1",
                               description="The domain receives mail but publishes no SPF policy, which makes spoofing its sender address easier.",
                               recommendation="Publish an SPF TXT record listing the servers allowed to send mail for the domain."))
        dmarc = _query(r, ctx, f"_dmarc.{host}", "TXT")
        if not any("v=dmarc1" in x.lower() for x in dmarc):
            out.append(Finding(key=f"dmarc:{host}", title=f"No DMARC policy for {host}", severity="low", location=host,
                               evidence=f"No TXT record with v=DMARC1 at _dmarc.{host}",
                               description="No DMARC policy was found, so receivers have no instructions for mail that fails SPF/DKIM.",
                               recommendation="Publish a DMARC record, starting with p=none and reporting enabled."))
    return out


def discover(r, ctx: ScanContext, domain: str) -> tuple[list[Finding], str]:
    if _query(r, ctx, f"{secrets.token_hex(8)}.{domain}", "A"):
        return [], f"{domain} uses wildcard DNS; brute-force discovery skipped"
    out: list[Finding] = []
    for word in WORDLIST:
        name = f"{word}.{domain}"
        addrs = _query(r, ctx, name, "A") + _query(r, ctx, name, "AAAA")
        if addrs:
            out.append(Finding(key=f"sub:{name}", title=f"Subdomain discovered: {name}", severity="info", location=name,
                               evidence=f"{name} resolves to {', '.join(addrs)}",
                               description="The name resolves in public DNS. Make sure every discovered host is in the asset inventory."))
    return out, ""


def run(ctx: ScanContext) -> AdapterResult:
    hosts = _hosts(ctx)
    if not hosts:
        raise AdapterError("DNS methods need a host name target")
    r = _resolver(ctx)
    findings: list[Finding] = []
    notes: list[str] = []
    for h in hosts:
        if "dns_enumeration" in ctx.methods:
            findings += enumerate_host(r, ctx, h)
        if "subdomain_discovery" in ctx.methods:
            if ctx.asset_type != "domain":
                notes.append(f"subdomain discovery skipped for {h}: only domain assets support it")
                continue
            f, note = discover(r, ctx, h)
            findings += f
            if note:
                notes.append(note)
    raw = "\n\n".join(f.evidence for f in findings)
    return AdapterResult(tool=TOOL, version=f"dnspython {dns.version.version}", findings=findings, raw=raw, summary={"hosts": hosts, "notes": notes}, log="\n".join(notes))
