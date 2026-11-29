"""Adapter tests: parsers run on output captured from the real tools (tests/fixtures); where the tool is installed
the adapter is also run against a local target."""
import io
import json
import shutil
import socket
import ssl
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import pytest

from app.core.runtime_config import ScannerConfig
from app.scanning import guard, source
from app.scanning.adapters import dns_adapter, http_adapter, nmap_adapter, source_adapter, tls_adapter, zap_adapter
from app.scanning.base import AdapterError, AdapterUnavailable, RateLimiter, ScanCancelled, ScanContext, ScanTimeout, run_process

FX = Path(__file__).parent / "fixtures"
CFG = ScannerConfig()


def ctx(targets, ips=None, methods=("port_scan",), rps=20, seconds=60, **kw):
    return ScanContext(methods=tuple(methods), targets=targets, ips=ips or {}, rps=rps, deadline=time.monotonic() + seconds, params=kw.pop("params", {}),
                       asset_type=kw.pop("asset_type", "domain"), limiter=RateLimiter(1000), **kw)


# ---- nmap -----------------------------------------------------------------------------------------
def test_nmap_parser_on_real_output():
    findings, summary = nmap_adapter.parse((FX / "nmap_local.xml").read_text())
    assert summary["hosts_up"] == 1 and summary["open_ports"] == 1
    assert findings[0].location == "127.0.0.1:18443/tcp" and findings[0].severity == "info" and "state=open" in findings[0].evidence


def test_nmap_exposure_rules_label_themselves_as_rules():
    xml = """<nmaprun version="7"><host><status state="up"/><address addr="203.0.113.5" addrtype="ipv4"/><ports>
      <port protocol="tcp" portid="23"><state state="open" reason="syn-ack"/><service name="telnet"/></port>
      <port protocol="tcp" portid="3306"><state state="open" reason="syn-ack"/><service name="mysql" product="MySQL" version="8.0"/></port>
      <port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https"/></port>
      <port protocol="tcp" portid="80"><state state="closed" reason="reset"/></port></ports></host></nmaprun>"""
    f, s = nmap_adapter.parse(xml)
    assert {x.location: x.severity for x in f} == {"203.0.113.5:23/tcp": "high", "203.0.113.5:3306/tcp": "medium", "203.0.113.5:443/tcp": "info"}
    assert all("rule-based" in x.description for x in f if x.severity != "info") and s["open_ports"] == 3


def test_nmap_xml_entities_are_rejected():
    from defusedxml import DTDForbidden, EntitiesForbidden
    bomb = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><nmaprun>&b;</nmaprun>'
    with pytest.raises((EntitiesForbidden, DTDForbidden)):
        nmap_adapter.parse(bomb)


def test_nmap_command_is_safe():
    c = ctx(["203.0.113.0/28"], methods=("port_scan", "service_detection"), rps=7)
    args = nmap_adapter.build_args(c, ["203.0.113.0/28", "198.51.100.4"])
    assert "-sT" in args and "-sV" in args and "-sS" not in args and "--script" not in args and not any(a.startswith("-sC") for a in args)
    assert args[args.index("--max-rate") + 1] == "7" and args[-3:] == ["--", "203.0.113.0/28", "198.51.100.4"]
    with pytest.raises(ValueError):                                              # an option smuggled in as a target is refused
        nmap_adapter.build_args(c, ["--script=vuln", "10.0.0.1"])
    with pytest.raises(ValueError):
        nmap_adapter.build_args(c, ["10.0.0.1; rm -rf /"])


def test_nmap_availability_follows_config(monkeypatch):
    assert nmap_adapter.availability(ScannerConfig(nmap_enabled=False))[0] is False
    monkeypatch.setattr(shutil, "which", lambda n: None)
    ok, why = nmap_adapter.availability(CFG)
    assert not ok and "not installed" in why


@pytest.mark.skipif(not shutil.which("nmap"), reason="nmap not installed")
def test_nmap_runs_against_a_local_listener():
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); port = srv.getsockname()[1]
    try:
        res = nmap_adapter.run(ctx(["127.0.0.1"], {"127.0.0.1": ["127.0.0.1"]}, params={"ports": str(port)}))
    finally:
        srv.close()
    assert res.tool == "nmap" and res.summary["open_ports"] == 1 and res.findings[0].location == f"127.0.0.1:{port}/tcp"
    assert res.raw.startswith("<?xml")


# ---- sslyze ----------------------------------------------------------------------------------------
def test_tls_findings_from_real_sslyze_output():
    doc = json.loads((FX / "sslyze_selfsigned.json").read_text())
    f, info = tls_adapter.analyze(doc, "test.example.com:18443", now=datetime(2026, 11, 28, tzinfo=timezone.utc))
    titles = {x.title: x for x in f}
    assert any("expires in" in t for t in titles) and any("fails validation" in t for t in titles)
    assert info["tls"] is True and info["protocols"]["TLS 1.0"] is False
    assert all(x.evidence.startswith("sslyze") for x in f)


def test_tls_flags_legacy_protocols_expiry_and_weak_ciphers():
    doc = json.loads((FX / "sslyze_selfsigned.json").read_text())
    sr = doc["server_scan_results"][0]["scan_result"]
    sr["tls_1_0_cipher_suites"]["result"].update(is_tls_version_supported=True, accepted_cipher_suites=[{"cipher_suite": {"name": "TLS_RSA_WITH_3DES_EDE_CBC_SHA"}}])
    f, _ = tls_adapter.analyze(doc, "x:443", now=datetime(2027, 1, 1, tzinfo=timezone.utc))
    got = {x.title: x.severity for x in f}
    assert got["TLS 1.0 is enabled on x:443"] == "medium" and got["Weak cipher suites accepted on x:443"] == "medium" and got["Certificate on x:443 has expired"] == "high"
    sr["tls_1_2_cipher_suites"]["result"]["is_tls_version_supported"] = False
    sr["tls_1_3_cipher_suites"]["result"]["is_tls_version_supported"] = False
    assert "x:443 does not support TLS 1.2 or TLS 1.3" in {x.title for x in tls_adapter.analyze(doc, "x:443")[0]}


def test_tls_no_service_is_not_a_finding():
    f, info = tls_adapter.analyze({"server_scan_results": [{"scan_status": "ERROR_NO_CONNECTIVITY", "scan_result": None}]}, "x:1")
    assert f == [] and info["tls"] is False


def _tls_server():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t.example.com")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(7).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=5)).sign(key, hashes.SHA256()))
    import tempfile
    d = tempfile.mkdtemp()
    open(f"{d}/c.pem", "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(f"{d}/k.pem", "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    sc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sc.minimum_version = ssl.TLSVersion.TLSv1_2; sc.load_cert_chain(f"{d}/c.pem", f"{d}/k.pem")
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 0)); s.listen(50)
    stop = threading.Event()
    def serve():
        s.settimeout(0.3)
        while not stop.is_set():
            try:
                c, _ = s.accept()
            except OSError:
                continue
            try:
                sc.wrap_socket(c, server_side=True).close()
            except Exception:
                c.close()
    threading.Thread(target=serve, daemon=True).start()
    return s.getsockname()[1], lambda: (stop.set(), s.close())


@pytest.mark.skipif(not shutil.which("sslyze"), reason="sslyze not installed")
def test_sslyze_runs_against_a_local_tls_server():
    port, stop = _tls_server()
    try:
        res = tls_adapter.run(ctx(["t.example.com"], {"t.example.com": ["127.0.0.1"]}, methods=("tls_audit",), seconds=120, params={"tls_ports": [port]}))
    finally:
        stop()
    titles = [f.title for f in res.findings]
    assert res.tool == "sslyze" and res.version and any("expires in" in t for t in titles) and any("fails validation" in t for t in titles)
    assert res.summary["endpoints"][0]["protocols"]["SSL 3.0"] is False


# ---- static analysis ---------------------------------------------------------------------------------
def test_bandit_parser_redacts_secrets_everywhere():
    d = json.loads((FX / "bandit_sample.json").read_text())
    for r in d["results"]:
        r["filename"] = "/src/" + r["filename"].split("/")[-1]
    f = source_adapter.parse_bandit(d, "/src")
    assert {x.severity for x in f} >= {"high", "medium", "low"}
    assert not any("hunter2" in x.evidence for x in f)                           # the secret appears in neighbouring lines of other findings too
    assert any(x.cwe_id == "CWE-78" for x in f) and all(x.location.startswith("app.py:") for x in f)


@pytest.mark.skipif(not (shutil.which("bandit") and shutil.which("semgrep")), reason="bandit/semgrep not installed")
def test_static_analysis_runs_both_tools(tmp_path):
    (tmp_path / "app.py").write_text('import subprocess\npassword = "hunter2hunter2"\nsubprocess.call(input(), shell=True)\nresult = eval(input())\n')
    res = source_adapter.run(ctx([], methods=("static_analysis",), params={"source_dir": str(tmp_path)}, settings={"bandit_enabled": True, "semgrep_enabled": True}))
    assert set(res.summary["analyzers"]) == {"bandit", "semgrep"}
    keys = {f.key.split(":")[0] for f in res.findings}
    assert keys == {"bandit", "semgrep"} and any("python-eval" in f.key for f in res.findings)
    assert "hunter2" not in "".join(f.evidence for f in res.findings)


def test_static_analysis_needs_an_archive():
    with pytest.raises(AdapterError):
        source_adapter.run(ctx([], methods=("static_analysis",)))


def _zip(entries, symlink=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
        if symlink:
            i = zipfile.ZipInfo(symlink); i.external_attr = (0o120777 << 16); z.writestr(i, "/etc/passwd")
    buf.seek(0)
    return buf


@pytest.fixture
def uploads(monkeypatch, tmp_path):
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path / "up"))


def test_archive_validation(uploads):
    org = "11111111-1111-1111-1111-111111111111"
    for entries, kw in [({"../evil.py": "x"}, {}), ({"/abs.py": "x"}, {}), ({"a/../../b.py": "x"}, {}), ({"ok.py": "x"}, {"symlink": "link"})]:
        with pytest.raises(source.ArchiveError):
            source.save_upload(org, _zip(entries, **kw))
    with pytest.raises(source.ArchiveError):
        source.save_upload(org, io.BytesIO(b"not a zip"))
    with pytest.raises(source.ArchiveError, match="bomb"):
        source.save_upload(org, _zip({"big.txt": "A" * 60_000_000}))
    assert not list((Path(source.upload_dir()) / org).glob("*"))                # rejected uploads are not kept
    uid, info = source.save_upload(org, _zip({"src/app.py": "print(1)"}))
    d = source.extract(org, uid)
    try:
        assert (Path(d) / "src" / "app.py").read_text() == "print(1)" and info["files"] == 1
    finally:
        source.discard(d)
    assert not Path(d).exists()
    with pytest.raises(source.ArchiveError):
        source.extract(org, "../../etc/passwd")
    assert source.exists(org, uid) and not source.exists("22222222-2222-2222-2222-222222222222", uid)       # uploads are per company


# ---- http fingerprinting ---------------------------------------------------------------------------------
class _H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Server", "demo/2.4.1"); self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "sid=SECRETVALUE; Path=/")
        self.end_headers(); self.wfile.write(b"<html><meta name='generator' content='DemoCMS 1.0'></html>")
    def log_message(self, *a): pass


def test_http_adapter_against_a_local_server_pins_ip_and_hides_cookie_values():
    srv = HTTPServer(("127.0.0.1", 0), _H); port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        res = http_adapter.run(ctx([f"http://site.example.com:{port}/"], {"site.example.com": ["127.0.0.1"]}, methods=("tech_fingerprinting",)))
    finally:
        srv.shutdown()
    titles = " | ".join(f.title for f in res.findings)
    assert "demo/2.4.1" in titles and "Server header discloses" in titles and "unencrypted HTTP" in titles and "Cookie sid missing" in titles and "DemoCMS" in titles
    assert "SECRETVALUE" not in "".join(f.evidence for f in res.findings) + res.raw


def test_http_adapter_errors_when_nothing_answers():
    with pytest.raises(AdapterError):
        http_adapter.run(ctx(["http://site.example.com:9/"], {"site.example.com": ["127.0.0.1"]}, methods=("tech_fingerprinting",)))


# ---- dns -------------------------------------------------------------------------------------------------------
class FakeResolver:
    def __init__(self, zone): self.zone = zone
    def resolve(self, name, rtype):
        import dns.resolver
        if (name, rtype) not in self.zone:
            raise dns.resolver.NXDOMAIN()
        class A:
            def __init__(s, t): s.t = t
            def to_text(s): return s.t
        return [A(x) for x in self.zone[(name, rtype)]]


def test_dns_enumeration_flags_missing_mail_protections():
    r = FakeResolver({("acme.example.com", "A"): ["203.0.113.5"], ("acme.example.com", "MX"): ["10 mx.acme.example.com."], ("acme.example.com", "TXT"): ['"hello"']})
    f = dns_adapter.enumerate_host(r, ctx(["acme.example.com"], methods=("dns_enumeration",)), "acme.example.com")
    assert [x.title for x in f] == ["DNS records for acme.example.com", "No SPF record for acme.example.com", "No DMARC policy for acme.example.com"]
    r.zone[("acme.example.com", "TXT")] = ['"v=spf1 -all"']; r.zone[("_dmarc.acme.example.com", "TXT")] = ['"v=DMARC1; p=reject"']
    assert [x.title for x in dns_adapter.enumerate_host(r, ctx(["x"]), "acme.example.com")] == ["DNS records for acme.example.com"]


def test_subdomain_discovery_and_wildcard_protection():
    r = FakeResolver({("www.acme.example.com", "A"): ["203.0.113.5"], ("vpn.acme.example.com", "A"): ["10.1.1.1"]})
    f, note = dns_adapter.discover(r, ctx(["acme.example.com"], methods=("subdomain_discovery",)), "acme.example.com")
    assert {x.location for x in f} == {"www.acme.example.com", "vpn.acme.example.com"} and note == ""

    class Wild(FakeResolver):
        def resolve(self, name, rtype):
            return FakeResolver({(name, rtype): ["1.2.3.4"]}).resolve(name, rtype)
    f, note = dns_adapter.discover(Wild({}), ctx(["acme.example.com"], methods=("subdomain_discovery",)), "acme.example.com")
    assert f == [] and "wildcard" in note


def test_dns_adapter_only_for_hostnames():
    with pytest.raises(AdapterError):
        dns_adapter.run(ctx(["10.0.0.0/24", "10.0.0.5"], methods=("dns_enumeration",)))


# ---- zap -----------------------------------------------------------------------------------------------------------
def _zap_transport(calls, alerts, status_seq=("40", "100"), reachable=True):
    state = {"i": 0}
    def handler(req: httpx.Request) -> httpx.Response:
        if not reachable:
            raise httpx.ConnectError("down")
        path = req.url.path.removeprefix("/JSON/").rstrip("/")
        calls.append((path, dict(req.url.params)))
        body = {"core/view/version": {"version": "2.15.0"}, "spider/action/scan": {"scan": "5"}, "pscan/view/recordsToScan": {"recordsToScan": "0"},
                "alert/view/alerts": {"alerts": alerts}}.get(path, {"Result": "OK"})
        if path == "spider/view/status":
            body = {"status": status_seq[min(state["i"], len(status_seq) - 1)]}; state["i"] += 1
        return httpx.Response(200, json=body)
    return httpx.MockTransport(handler)


ALERTS = [
    {"pluginId": "10038", "alert": "Content Security Policy (CSP) Header Not Set", "riskcode": "2", "risk": "Medium", "confidence": "High", "url": "https://app.example.com/",
     "param": "", "evidence": "", "description": "CSP missing", "solution": "Set a CSP", "cweid": "693", "method": "GET"},
    {"pluginId": "10038", "alert": "Content Security Policy (CSP) Header Not Set", "riskcode": "2", "risk": "Medium", "confidence": "High", "url": "https://app.example.com/",
     "param": "", "evidence": "", "description": "dup", "cweid": "693", "method": "GET"},
    {"pluginId": "10096", "alert": "Timestamp Disclosure", "riskcode": "0", "risk": "Informational", "confidence": "Low", "url": "https://app.example.com/a", "param": "", "evidence": "1700000000", "description": "d", "cweid": "200"},
    {"pluginId": "1", "alert": "Noise", "riskcode": "3", "risk": "High", "confidence": "False Positive", "url": "https://app.example.com/z", "description": "d"},
]


def test_zap_flow_scopes_the_context_and_cleans_up(monkeypatch):
    monkeypatch.setattr(zap_adapter.time, "sleep", lambda s: None)
    calls = []
    c = ctx(["https://app.example.com"], methods=("web_baseline",), settings={"zap_url": "http://zap:8080", "zap_api_key": "k"})
    res = zap_adapter.run(c, _zap_transport(calls, ALERTS))
    names = [p for p, _ in calls]
    assert names[0] == "core/view/version" and "spider/action/scan" in names and names.index("spider/action/scan") < names.index("alert/view/alerts")
    assert names[-3:] == ["context/action/removeContext", "alert/action/deleteAllAlerts", "core/action/newSession"]
    inc = dict(calls)["context/action/includeInContext"]
    assert inc["regex"] == r"^https://app\.example\.com/.*" and all(p.get("apikey") == "k" for _, p in calls)
    assert [(f.severity, f.cwe_id) for f in res.findings] == [("medium", "CWE-693"), ("info", "CWE-200")]       # duplicates and false positives dropped
    assert res.version == "2.15.0" and res.summary["mode"] == "spider + passive rules"


def test_zap_cleanup_runs_even_when_cancelled(monkeypatch):
    monkeypatch.setattr(zap_adapter.time, "sleep", lambda s: None)
    calls = []
    n = {"i": 0}
    def cancelled():
        n["i"] += 1
        return n["i"] > 1
    c = ctx(["https://app.example.com"], methods=("web_baseline",), settings={"zap_url": "http://zap:8080"}, cancelled=cancelled)
    with pytest.raises(ScanCancelled):
        zap_adapter.run(c, _zap_transport(calls, ALERTS, status_seq=("10",)))
    assert "core/action/newSession" in [p for p, _ in calls]


def test_zap_unreachable_or_unconfigured_is_unavailable():
    with pytest.raises(AdapterUnavailable):
        zap_adapter.run(ctx(["https://a.example.com"], methods=("web_baseline",), settings={"zap_url": "http://zap:8080"}), _zap_transport([], [], reachable=False))
    with pytest.raises(AdapterUnavailable):
        zap_adapter.run(ctx(["https://a.example.com"], methods=("web_baseline",)))
    assert zap_adapter.availability(ScannerConfig(zap_url=None))[0] is False and zap_adapter.availability(ScannerConfig(zap_url="http://z"))[0] is True


# ---- process control and the guard ---------------------------------------------------------------------
def test_run_process_stops_on_cancel_and_timeout():
    flag = {"stop": False}
    threading.Timer(0.6, lambda: flag.update(stop=True)).start()
    t0 = time.monotonic()
    with pytest.raises(ScanCancelled):
        run_process(["sleep", "30"], ctx([], cancelled=lambda: flag["stop"]))
    assert time.monotonic() - t0 < 5
    with pytest.raises(ScanTimeout):
        run_process(["sleep", "30"], ctx([], seconds=0.8))
    code, out, _ = run_process(["echo", "hello"], ctx([]))
    assert (code, out.strip()) == (0, "hello")


def test_run_process_gets_a_minimal_environment(monkeypatch):
    monkeypatch.setenv("JWT_SECRET", "super-secret-value")
    _, out, _ = run_process(["env"], ctx([]))
    assert "super-secret-value" not in out and "JWT_SECRET" not in out          # tools never inherit platform secrets


def test_rate_limiter_spaces_requests():
    rl = RateLimiter(20); t0 = time.monotonic()
    for _ in range(5):
        rl.wait()
    assert time.monotonic() - t0 >= 0.18


@pytest.mark.parametrize("target,ranges,ok", [
    ("api.acme.example.com", ["acme.example.com"], True), ("acme.example.com", ["acme.example.com"], True), ("evilacme.example.com", ["acme.example.com"], False),
    ("https://acme.example.com:8443/x", ["acme.example.com"], True), ("10.20.0.7", ["10.20.0.0/24"], True), ("10.20.0.0/28", ["10.20.0.0/24"], True),
    ("10.20.0.0/16", ["10.20.0.0/24"], False), ("10.20.1.1", ["10.20.0.0/24"], False), ("10.20.0.7", ["acme.example.com"], False), ("acme.example.com", ["10.20.0.0/24"], False),
    ("2001:db8::5", ["10.20.0.0/24"], False)])
def test_in_ranges(target, ranges, ok):
    assert guard.in_ranges(target, ranges) is ok


@pytest.mark.parametrize("host,internal", [("127.0.0.1", True), ("169.254.169.254", True), ("0.0.0.0", True), ("10.0.0.5", False), ("10.0.0.0/24", False), ("::1", True)])
def test_resolve_refuses_dangerous_addresses(host, internal):
    with pytest.raises(guard.GuardError):
        guard.resolve(host, internal_ok=internal)


def test_resolve_checks_every_address_a_name_returns(monkeypatch):
    def fake(host, *a, **k):
        return [(2, 1, 6, "", ("93.184.216.34", 0)), (2, 1, 6, "", ("10.0.0.9", 0))]
    monkeypatch.setattr(socket, "getaddrinfo", fake)
    with pytest.raises(guard.GuardError, match="10.0.0.9"):
        guard.resolve("rebind.example.com", internal_ok=False)
    assert guard.resolve("rebind.example.com", internal_ok=True) == ["10.0.0.9", "93.184.216.34"]
