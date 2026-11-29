"""Ownership proof checks. Network calls live in two small functions so tests can replace them."""
from __future__ import annotations

import ipaddress
import socket

import dns.exception
import dns.resolver
import httpx

TXT_PREFIX = "_bheeshma-verify."
TXT_VALUE = "bheeshma-verification={token}"
HTTP_PATH = "/.well-known/bheeshma-verification.txt"
MAX_BODY = 2048


class VerificationError(Exception):
    """The proof was not found or could not be checked; the message is safe to show the user."""


def instructions(method: str, host: str | None, token: str) -> dict:
    if method == "dns_txt":
        return {"method": method, "record_name": TXT_PREFIX + host, "record_type": "TXT",
                "record_value": TXT_VALUE.format(token=token)}
    if method == "http_file":
        return {"method": method, "url": f"http://{host}{HTTP_PATH}", "file_content": token}
    return {"method": method}


def check_dns_txt(host: str, token: str) -> None:
    try:
        answers = dns.resolver.resolve(TXT_PREFIX + host, "TXT", lifetime=5)
    except dns.resolver.NXDOMAIN:
        raise VerificationError(f"No TXT record found at {TXT_PREFIX}{host}. DNS changes can take a while to propagate.") from None
    except dns.resolver.NoAnswer:
        raise VerificationError(f"{TXT_PREFIX}{host} exists but has no TXT record.") from None
    except (dns.exception.DNSException, OSError):
        raise VerificationError("DNS lookup failed. Try again shortly.") from None
    want = TXT_VALUE.format(token=token)
    for rr in answers:
        if "".join(part.decode("utf-8", "ignore") for part in rr.strings).strip() == want:
            return
    raise VerificationError("A TXT record was found but its value does not match the verification token.")


def _public_ips(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, 80, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise VerificationError("The host name does not resolve.") from None
    ips = sorted({i[4][0] for i in infos})
    if not ips or not all(ipaddress.ip_address(ip).is_global for ip in ips):
        raise VerificationError("The host resolves to a non-public address; use DNS or manual verification.")
    return ips


def check_http_file(host: str, token: str) -> None:
    ip = _public_ips(host)[0]
    # Connect to the vetted IP (not the name) so a DNS answer cannot change between check and connect.
    url = f"http://[{ip}]{HTTP_PATH}" if ":" in ip else f"http://{ip}{HTTP_PATH}"
    try:
        with httpx.Client(timeout=5, follow_redirects=False) as c, c.stream("GET", url, headers={"Host": host}) as r:
            if r.status_code != 200:
                raise VerificationError(f"Expected HTTP 200 at http://{host}{HTTP_PATH}, got {r.status_code}.")
            body = b"".join(r.iter_bytes())[:MAX_BODY].decode("utf-8", "ignore")
    except httpx.HTTPError:
        raise VerificationError(f"Could not fetch http://{host}{HTTP_PATH}.") from None
    if token not in body.split():
        raise VerificationError("The file was found but does not contain the verification token.")
