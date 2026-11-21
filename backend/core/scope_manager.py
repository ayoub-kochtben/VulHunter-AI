"""Scope Manager: every outgoing request MUST pass through `ScopeGuard.check()`.

Guarantees:
- host allowlist (exact host or explicit "*.domain" wildcard), port-aware
- optional path-prefix allowlist and path exclusions
- only safe/idempotent methods unless active testing is explicitly authorized,
  and never destructive methods (DELETE/PUT/PATCH are always blocked)
- per-target request budget, rate limit and stop flag
- every decision is written to the audit log
"""
from __future__ import annotations

import asyncio
import json
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from backend.config import settings
from backend.db import now_iso

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
ACTIVE_METHODS = {"POST"}  # form submission, only with active authorization
FORBIDDEN_METHODS = {"DELETE", "PUT", "PATCH", "TRACE", "CONNECT"}

_audit_lock = threading.Lock()


def audit(event: str, **data) -> None:
    line = json.dumps({"ts": now_iso(), "event": event, **data}, default=str)
    with _audit_lock:
        with open(settings.audit_log, "a", encoding="utf-8") as f:
            f.write(line + "\n")


class ScopeViolation(Exception):
    pass


class BudgetExceeded(Exception):
    pass


class InvestigationStopped(Exception):
    pass


def normalize_host(entry: str) -> str:
    """Accept 'host', 'host:port' or a full URL and return 'host[:port]' lowercase."""
    entry = entry.strip().lower()
    if "://" in entry:
        p = urlsplit(entry)
        return p.netloc
    return entry.rstrip("/")


def host_matches(netloc: str, allowed: str) -> bool:
    netloc, allowed = netloc.lower(), normalize_host(allowed)
    host, _, port = netloc.partition(":")
    a_host, _, a_port = allowed.partition(":")
    if a_port and a_port != port:
        return False
    if a_host.startswith("*."):
        base = a_host[2:]
        return host == base or host.endswith("." + base)
    return host == a_host


@dataclass
class ScopeGuard:
    target_id: str
    allowed_hosts: list[str]
    allowed_path_prefixes: list[str] = field(default_factory=list)
    excluded_paths: list[str] = field(default_factory=list)
    active_authorized: bool = False
    rate_limit_rps: float = settings.safety.default_rate_limit_rps
    max_requests: int = settings.safety.default_max_requests
    investigation_id: str | None = None
    requests_used: int = 0
    stopped: bool = False
    _last: float = 0.0
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    @classmethod
    def from_target(cls, target: dict, investigation_id: str | None = None,
                    active: bool | None = None) -> "ScopeGuard":
        return cls(
            target_id=target["id"],
            allowed_hosts=target["allowed_hosts"],
            allowed_path_prefixes=target.get("allowed_path_prefixes") or [],
            excluded_paths=target.get("excluded_paths") or [],
            active_authorized=bool(target["active_testing_authorized"]) if active is None
            else (active and bool(target["active_testing_authorized"])),
            rate_limit_rps=target.get("rate_limit_rps") or settings.safety.default_rate_limit_rps,
            max_requests=target.get("max_requests") or settings.safety.default_max_requests,
            investigation_id=investigation_id,
        )

    def in_scope(self, url: str) -> tuple[bool, str]:
        p = urlsplit(url)
        if p.scheme not in ("http", "https"):
            return False, f"scheme '{p.scheme}' not allowed"
        if not any(host_matches(p.netloc, h) for h in self.allowed_hosts):
            return False, f"host '{p.netloc}' not in allowlist"
        path = p.path or "/"
        if self.allowed_path_prefixes and not any(path.startswith(x) for x in self.allowed_path_prefixes):
            return False, f"path '{path}' outside allowed prefixes"
        if any(path.startswith(x) for x in self.excluded_paths if x):
            return False, f"path '{path}' explicitly excluded"
        return True, "ok"

    def check(self, method: str, url: str, *, active: bool = False) -> None:
        """Raise if the request must not be sent. `active` = request carries test input."""
        method = method.upper()
        ok, reason = self.in_scope(url)
        if self.stopped:
            raise InvestigationStopped("investigation stopped by user")
        if not ok:
            audit("blocked_out_of_scope", target=self.target_id, inv=self.investigation_id,
                  method=method, url=url, reason=reason)
            raise ScopeViolation(reason)
        if method in FORBIDDEN_METHODS:
            audit("blocked_method", target=self.target_id, method=method, url=url)
            raise ScopeViolation(f"method {method} is never allowed (no data modification)")
        if (active or method in ACTIVE_METHODS) and not self.active_authorized:
            audit("blocked_active_not_authorized", target=self.target_id, method=method, url=url)
            raise ScopeViolation("active testing not authorized for this target (passive mode)")
        if method not in SAFE_METHODS | ACTIVE_METHODS:
            raise ScopeViolation(f"method {method} not supported")
        if self.requests_used >= self.max_requests:
            audit("blocked_budget", target=self.target_id, inv=self.investigation_id, url=url)
            raise BudgetExceeded(f"request budget of {self.max_requests} exhausted")

    async def acquire(self) -> None:
        """Rate limiter; call right before sending."""
        async with self._lock:
            if self.stopped:
                raise InvestigationStopped("investigation stopped by user")
            gap = 1.0 / max(self.rate_limit_rps, 0.1)
            wait = self._last + gap - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = time.monotonic()
            self.requests_used += 1

    def stop(self) -> None:
        self.stopped = True
        audit("investigation_stopped", target=self.target_id, inv=self.investigation_id)


def validate_target_definition(base_url: str, allowed_hosts: list[str]) -> list[str]:
    """Return list of problems (empty = ok). The base URL must be inside the allowlist."""
    problems = []
    p = urlsplit(base_url)
    if p.scheme not in ("http", "https") or not p.netloc:
        problems.append("base_url must be an absolute http(s) URL")
    if not allowed_hosts:
        problems.append("at least one allowed host is required")
    for h in allowed_hosts:
        h = normalize_host(h)
        if h in ("*", "*.", "") or h.startswith("*.") and h.count(".") < 2:
            problems.append(f"allowlist entry '{h}' is too broad")
    if p.netloc and not any(host_matches(p.netloc, h) for h in allowed_hosts):
        problems.append("base_url host is not in the allowlist")
    return problems
