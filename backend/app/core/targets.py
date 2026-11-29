"""Scan-target validation and scope matching.

Everything a scan may touch is normalized here first. Targets that could hit
the platform itself or cloud metadata services (loopback, link-local,
multicast, unspecified) are refused outright, whatever the company claims.
Private ranges are allowed only for internal_network assets, where the
company supplies a manual ownership attestation.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_BLOCKED_HOSTS = {"localhost", "localhost.localdomain", "metadata.google.internal"}
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain")
MIN_PREFIX_V4, MIN_PREFIX_V6 = 16, 48  # an authorization may not cover a huge network


class TargetError(ValueError):
    pass


def _check_ip(ip: ipaddress._BaseAddress, allow_private: bool) -> None:
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise TargetError(f"{ip} is not a scannable address (loopback, link-local, multicast or reserved)")
    if ip.is_private and not allow_private:
        raise TargetError(f"{ip} is a private address; register it as an internal network asset")


def _hostname(raw: str) -> str:
    host = raw.strip().lower().rstrip(".")
    if not host or len(host) > 253 or "." not in host:
        raise TargetError("Enter a fully qualified domain name such as app.example.com")
    if host in _BLOCKED_HOSTS or host.endswith(_BLOCKED_SUFFIXES):
        raise TargetError(f"{host} is not a scannable host")
    if not all(_LABEL.match(label) for label in host.split(".")) or host.split(".")[-1].isdigit():
        raise TargetError("Invalid domain name")
    return host


def _host_or_ip(raw: str, allow_private: bool) -> str:
    try:
        ip = ipaddress.ip_address(raw.strip().strip("[]"))
    except ValueError:
        return _hostname(raw)
    _check_ip(ip, allow_private)
    return str(ip)


def _cidr(raw: str, allow_private: bool) -> str:
    try:
        net = ipaddress.ip_network(raw.strip(), strict=True)
    except ValueError:
        raise TargetError("Enter a valid network in CIDR form, for example 10.20.0.0/24") from None
    if net.prefixlen < (MIN_PREFIX_V4 if net.version == 4 else MIN_PREFIX_V6):
        raise TargetError(f"Network is too large; the smallest prefix allowed is /{MIN_PREFIX_V4 if net.version == 4 else MIN_PREFIX_V6}")
    _check_ip(net.network_address, allow_private)
    return str(net)


def _url(raw: str) -> str:
    parts = urlsplit(raw.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise TargetError("Enter a full URL starting with http:// or https://")
    if parts.username or parts.password:
        raise TargetError("URLs must not contain credentials")
    host = _host_or_ip(parts.hostname, allow_private=False)
    try:
        port = parts.port
    except ValueError:
        raise TargetError("Invalid port") from None
    netloc = f"[{host}]" if ":" in host else host
    if port and not (parts.scheme == "http" and port == 80) and not (parts.scheme == "https" and port == 443):
        netloc += f":{port}"
    path = parts.path.rstrip("/") or ""
    return f"{parts.scheme}://{netloc}{path}"


def normalize_target(asset_type: str, raw: str) -> str:
    """Canonical form of a target for the asset type, or TargetError."""
    if len(raw or "") > 500:
        raise TargetError("Target is too long")
    if asset_type == "domain":
        return _hostname(raw)
    if asset_type == "ip":
        return _host_or_ip(raw, allow_private=False) if _is_ip(raw) else _fail("An IP asset must be an IP address")
    if asset_type == "server":
        return _host_or_ip(raw, allow_private=False)
    if asset_type in ("web_app", "api"):
        return _url(raw)
    if asset_type == "internal_network":
        return _cidr(raw, allow_private=True)
    raise TargetError("Unknown asset type")


def _is_ip(raw: str) -> bool:
    try:
        ipaddress.ip_address(raw.strip().strip("[]"))
        return True
    except ValueError:
        return False


def _fail(msg: str):
    raise TargetError(msg)


def target_host(asset_type: str, target: str) -> str | None:
    """Hostname (not an IP, not a network) that ownership can be proven for by DNS or HTTP."""
    if asset_type in ("web_app", "api"):
        host = urlsplit(target).hostname
    elif asset_type in ("domain", "server"):
        host = target
    else:
        return None
    return None if host is None or _is_ip(host) else host


def in_scope(asset_type: str, target: str, candidate: str) -> bool:
    """Is `candidate` (a host, IP or CIDR a scan may touch) inside the asset's verified scope?"""
    cand = candidate.strip().lower().rstrip(".")
    if asset_type == "internal_network":
        net = ipaddress.ip_network(target)
        try:
            return ipaddress.ip_network(cand, strict=True).subnet_of(net)  # type: ignore[arg-type]
        except (ValueError, TypeError):
            return False
    if asset_type == "domain":  # proving a domain proves its subdomains
        return cand == target or cand.endswith("." + target)
    host = urlsplit(target).hostname if asset_type in ("web_app", "api") else target
    return cand == (host or "").lower()


def check_scope_entry(asset_type: str, candidate: str) -> str:
    """Validate and normalize one authorized-range entry."""
    if asset_type == "internal_network":
        return _cidr(candidate, allow_private=True)
    return _host_or_ip(candidate, allow_private=False)
