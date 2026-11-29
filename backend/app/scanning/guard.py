"""The scope guard: the last check before anything touches the network.

Every scan passes through here twice (when it is created and again when a worker
picks it up) because authorizations can be withdrawn and policies tightened in
between. A scan proceeds only if the asset is still verified, the authorization
is approved and inside its window, every method is allowlisted and permitted by
company policy, every target lies inside the authorized ranges, and every
address a name resolves to is public (or an authorized internal network).
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

from app.assets.service import authorization_usable
from app.core import targets as T
from app.core.scan_policy import SAFE_SCAN_METHODS
from app.models.models import Asset, ScanAuthorization


class GuardError(Exception):
    """Refusal reason, safe to show to the user."""


def _is_net(s: str) -> bool:
    return "/" in s


def host_of(target: str) -> str:
    if "://" in target:
        return (urlsplit(target).hostname or "").lower()
    return target.strip().lower().rstrip(".")


def in_ranges(target: str, ranges: list[str]) -> bool:
    host = host_of(target)
    try:
        net = ipaddress.ip_network(host, strict=True)
    except ValueError:
        net = None
    for r in ranges:
        try:
            rnet = ipaddress.ip_network(r, strict=True)
        except ValueError:                      # range is a hostname
            if net is None and (host == r or host.endswith("." + r)):
                return True
            continue
        if net is not None and net.version == rnet.version and net.subnet_of(rnet):  # type: ignore[arg-type]
            return True
    return False


def resolve(host: str, *, internal_ok: bool) -> list[str]:
    """Addresses to connect to. A name that resolves anywhere it should not is refused outright."""
    try:
        ipaddress.ip_network(host, strict=True)
    except ValueError:
        pass
    else:
        if "/" in host and not internal_ok:
            raise GuardError("Network ranges can only be scanned for internal network assets")
        try:
            T.check_scope_entry("internal_network" if internal_ok else "ip", host)
        except T.TargetError as e:
            raise GuardError(str(e)) from None
        return [host]
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise GuardError(f"{host} does not resolve") from None
    ips = sorted({i[4][0] for i in infos})
    for ip in ips:
        a = ipaddress.ip_address(ip)
        if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved or (a.is_private and not internal_ok):
            raise GuardError(f"{host} resolves to {ip}, which is not a permitted scan address")
    if not ips:
        raise GuardError(f"{host} does not resolve")
    return ips


def check_job(*, asset: Asset, authz: ScanAuthorization, methods: list[str], targets: list[str], policy_methods: list[str],
              policy_rps: int, now=None) -> dict[str, list[str]]:
    """Raise GuardError unless the scan may run; return {target host: vetted IPs}."""
    ok, why = authorization_usable(authz, asset, now)
    if not ok:
        raise GuardError(why)
    if not methods:
        raise GuardError("No scan methods selected")
    for m in methods:
        if m not in SAFE_SCAN_METHODS:
            raise GuardError(f"{m} is not an allowed scan method")
        if m not in authz.allowed_methods:
            raise GuardError(f"{m} is not covered by the approved authorization")
        if m not in policy_methods:
            raise GuardError(f"{m} is not allowed by your company's security policy")
    if authz.max_requests_per_second > policy_rps:
        raise GuardError("The authorization exceeds the company's current rate limit")
    if not targets:
        raise GuardError("No targets")
    internal = asset.asset_type.value == "internal_network"
    ips: dict[str, list[str]] = {}
    for t in targets:
        if not in_ranges(t, list(authz.authorized_ranges)):
            raise GuardError(f"{t} is outside the authorized ranges")
        h = host_of(t)
        ips[h] = resolve(h, internal_ok=internal)
    return ips
