"""Shared pieces of the scanner framework: findings, results, context, subprocess control."""
from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

MAX_RAW_BYTES = 5_000_000
MAX_EVIDENCE_CHARS = 20_000


class AdapterUnavailable(Exception):
    """The tool or service this adapter needs is not installed, not enabled or not reachable."""


class AdapterError(Exception):
    """The tool ran but failed. The message is shown to operators; keep it free of secrets."""


class ScanCancelled(Exception):
    pass


class ScanTimeout(Exception):
    pass


@dataclass
class Finding:
    key: str                      # stable id inside the tool, includes the location; hashed into the fingerprint
    title: str
    description: str
    severity: str                 # critical|high|medium|low|info, derived from tool output by documented rules
    evidence: str                 # the observation the finding rests on, verbatim from the tool
    location: str = ""
    cve_ids: list[str] = field(default_factory=list)
    cwe_id: str | None = None
    recommendation: str | None = None


@dataclass
class AdapterResult:
    tool: str
    version: str | None = None
    findings: list[Finding] = field(default_factory=list)
    raw: str = ""                 # tool output kept as evidence (hashed, stored outside the database)
    summary: dict = field(default_factory=dict)
    log: str = ""


class RateLimiter:
    """Spaces calls so one scan never exceeds the authorized requests per second."""

    def __init__(self, rps: float):
        self.interval = 1.0 / max(rps, 0.1)
        self._next = 0.0

    def wait(self) -> None:
        now = time.monotonic()
        if now < self._next:
            time.sleep(self._next - now)
        self._next = max(now, self._next) + self.interval


@dataclass
class ScanContext:
    methods: tuple[str, ...]
    targets: list[str]                       # hosts / URLs / CIDRs, already inside the authorization
    ips: dict[str, list[str]]                # host -> vetted public (or authorized internal) IPs
    rps: int
    deadline: float                          # time.monotonic() value after which the scan must stop
    params: dict
    asset_type: str
    cancelled: Callable[[], bool] = lambda: False
    settings: dict = field(default_factory=dict)   # runtime configuration for adapters (e.g. ZAP URL and key); never logged
    limiter: RateLimiter = field(default_factory=lambda: RateLimiter(5))

    def check(self) -> None:
        if self.cancelled():
            raise ScanCancelled()
        if time.monotonic() >= self.deadline:
            raise ScanTimeout()

    def remaining(self) -> float:
        return max(1.0, self.deadline - time.monotonic())


def run_process(args: list[str], ctx: ScanContext, *, cwd: str | None = None, max_bytes: int = MAX_RAW_BYTES) -> tuple[int, str, str]:
    """Run a tool without a shell, polling for cancel/timeout, and kill its process group if asked to stop."""
    proc = subprocess.Popen(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            errors="replace", start_new_session=True, env={"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "/tmp"),  # nosec B108 - HOME fallback for tools; no data written there
                                   "LANG": "C.UTF-8"})
    out: list[str] = []; err: list[str] = []

    def drain(stream, sink):
        total = 0
        for chunk in iter(lambda: stream.read(8192), ""):
            total += len(chunk)
            if total <= max_bytes:
                sink.append(chunk)

    threads = [threading.Thread(target=drain, args=(proc.stdout, out), daemon=True), threading.Thread(target=drain, args=(proc.stderr, err), daemon=True)]
    for t in threads:
        t.start()
    try:
        while proc.poll() is None:
            ctx.check()
            time.sleep(0.25)
    except BaseException:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        raise
    for t in threads:
        t.join(timeout=5)
    return proc.returncode, "".join(out), "".join(err)
