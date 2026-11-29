"""Technology fingerprinting and passive response checks over plain HTTP requests (GET only, no redirects followed)."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

import httpx

from app.scanning.base import AdapterError, AdapterResult, Finding, ScanContext

METHODS = ("tech_fingerprinting",)
TOOL = "http"
UA = "BHEESHMA-Scanner/1.0 (authorized security assessment)"
MAX_BODY = 65536
VERSIONED = re.compile(r"\d+\.\d+")
TECH_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")


def availability(cfg) -> tuple[bool, str]:
    return True, "ready"


def _urls(ctx: ScanContext) -> list[tuple[str, str, str]]:
    """(url to show, host, path) for every request to make."""
    out = []
    for t in ctx.targets:
        if "://" in t:
            u = urlsplit(t)
            out.append((t, u.hostname.lower(), u.path or "/"))
        elif "/" not in t:
            out += [(f"https://{t}/", t, "/"), (f"http://{t}/", t, "/")]
    return out


def redact_cookie(cookie: str) -> str:
    """Keep the cookie name and attributes; the value is a credential and is never stored."""
    head, _, rest = cookie.partition(";")
    return f"{head.split('=', 1)[0]}=<redacted>;{rest}"


def _flags(cookie: str) -> tuple[str, set[str]]:
    parts = [p.strip() for p in cookie.split(";")]
    return parts[0].split("=", 1)[0], {p.split("=", 1)[0].lower() for p in parts[1:]} | {p.lower() for p in parts[1:] if "=" in p}


def analyze(url: str, status: int, headers: dict[str, str], cookies: list[str], body: str) -> list[Finding]:
    h = {k.lower(): v for k, v in headers.items()}
    https = url.startswith("https://")
    out: list[Finding] = []
    for name in TECH_HEADERS:
        if name in h:
            versioned = bool(VERSIONED.search(h[name]))
            out.append(Finding(key=f"tech:{url}:{name}", title=f"{name.title()} header discloses {h[name]}", severity="low" if versioned else "info", location=url,
                               evidence=f"GET {url} -> {status}\n{name}: {h[name]}",
                               description="The response names the software serving it" + (", including a version number that helps attackers look for known issues." if versioned else "."),
                               recommendation="Remove or genericize version details in server response headers." if versioned else None))
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']{1,100})', body, re.I)
    if gen:
        out.append(Finding(key=f"tech:{url}:generator", title=f"Page declares generator {gen.group(1)}", severity="info", location=url,
                           evidence=f'<meta name="generator" content="{gen.group(1)}">', description="The HTML identifies the CMS or framework that produced it."))
    if not https and 200 <= status < 300:
        out.append(Finding(key=f"plain:{url}", title=f"{url} is served over unencrypted HTTP", severity="medium", location=url, evidence=f"GET {url} -> {status} without redirecting to HTTPS",
                           description="Content is returned over plain HTTP, so traffic can be read or modified in transit.", recommendation="Redirect all HTTP requests to HTTPS and enable HSTS."))
    if status < 400 and 200 <= status < 300:
        shown = "\n".join(f"{k}: {v}" for k, v in sorted(h.items()) if k in ("content-type", "strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy"))
        evid = f"GET {url} -> {status}\n{shown}"
        checks = [
            ("hsts", https, "strict-transport-security" not in h, "Strict-Transport-Security header missing", "low", "Add Strict-Transport-Security with a long max-age.", "Strict-Transport-Security"),
            ("csp", True, "content-security-policy" not in h, "Content-Security-Policy header missing", "low", "Define a Content-Security-Policy that restricts script and frame sources.", "Content-Security-Policy"),
            ("nosniff", True, h.get("x-content-type-options", "").lower() != "nosniff", "X-Content-Type-Options: nosniff missing", "low", "Add X-Content-Type-Options: nosniff.", "X-Content-Type-Options: nosniff"),
            ("frame", True, "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""), "Clickjacking protection missing", "low",
             "Send X-Frame-Options or a CSP frame-ancestors directive.", "X-Frame-Options / CSP frame-ancestors"),
            ("referrer", True, "referrer-policy" not in h, "Referrer-Policy header missing", "info", "Add a Referrer-Policy header such as strict-origin-when-cross-origin.", "Referrer-Policy"),
        ]
        for key, applies, missing, title, sev, rec, absent in checks:
            if applies and missing:
                out.append(Finding(key=f"hdr:{url}:{key}", title=f"{title} on {url}", severity=sev, location=url, evidence=f"{evid}\n(not present: {absent})",
                                   description=f"The response to GET {url} does not include this protective header.", recommendation=rec))
    for c in cookies:
        name, flags = _flags(c)
        missing = [f for f, bad in (("Secure", https and "secure" not in flags), ("HttpOnly", "httponly" not in flags), ("SameSite", not any(x.startswith("samesite") for x in flags))) if bad]
        if missing:
            out.append(Finding(key=f"cookie:{url}:{name}", title=f"Cookie {name} missing {', '.join(missing)} on {url}", severity="low", location=url,
                               evidence=f"Set-Cookie for '{name}' lacks: {', '.join(missing)} (value not recorded)",
                               description="Session or tracking cookies should carry Secure, HttpOnly and SameSite attributes.",
                               recommendation="Set the missing cookie attributes."))
    return out


def fetch(ctx: ScanContext, url: str, host: str, path: str, ip: str):
    scheme = urlsplit(url).scheme
    port = urlsplit(url).port
    netloc = f"[{ip}]" if ":" in ip else ip
    target = f"{scheme}://{netloc}{':' + str(port) if port else ''}{path}"
    ctx.limiter.wait()
    with httpx.Client(timeout=min(10.0, ctx.remaining()), follow_redirects=False, verify=False,  # nosec B501 - a scanner must fingerprint targets with self-signed/expired certs; GET-only, IP pinned, no credentials sent
                      headers={"User-Agent": UA, "Host": host}) as c:
        with c.stream("GET", target, extensions={"sni_hostname": host}) as r:
            body = b"".join(r.iter_bytes())[:MAX_BODY].decode("utf-8", "replace")
            return r.status_code, dict(r.headers), r.headers.get_list("set-cookie"), body


def run(ctx: ScanContext) -> AdapterResult:
    findings: list[Finding] = []
    log: list[str] = []
    raws: list[str] = []
    reached = 0
    for url, host, path in _urls(ctx):
        ctx.check()
        ips = ctx.ips.get(host) or []
        if not ips:
            continue
        try:
            status, headers, cookies, body = fetch(ctx, url, host, path, ips[0])
        except (httpx.HTTPError, OSError) as e:
            log.append(f"{url}: {e.__class__.__name__}")
            continue
        reached += 1
        raws.append(f"GET {url} -> {status}\n" + "\n".join([f"{k}: {v}" for k, v in headers.items() if k.lower() != "set-cookie"]
                                                                  + [f"set-cookie: {redact_cookie(c)}" for c in cookies]))
        findings += analyze(url, status, headers, cookies, body)
    if not reached:
        raise AdapterError("No target answered over HTTP or HTTPS" + (f" ({'; '.join(log)[:200]})" if log else ""))
    return AdapterResult(tool=TOOL, version=f"httpx {httpx.__version__}", findings=findings, raw="\n\n".join(raws), summary={"responses": reached}, log="\n".join(log))
