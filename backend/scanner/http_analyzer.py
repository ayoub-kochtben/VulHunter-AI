"""Shared HTTP engine. All requests are scope-checked, rate-limited and stored as evidence."""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from backend import db
from backend.config import settings
from backend.core.scope_manager import ScopeGuard, audit

STORED_BODY_LIMIT = 200_000  # chars kept in the evidence DB


@dataclass
class Exchange:
    id: str
    method: str
    url: str
    request_headers: dict[str, str]
    request_body: str | None
    status: int | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    elapsed_ms: float = 0.0
    redirects: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    note: str | None = None

    @property
    def content_type(self) -> str:
        return self.response_headers.get("content-type", "")

    def summary(self) -> dict[str, Any]:
        d = asdict(self)
        d["body"] = self.body[:2000]
        d["body_length"] = len(self.body)
        return d


@dataclass
class FormInfo:
    action: str
    method: str
    inputs: list[dict[str, str]]


class HttpAnalyzer:
    def __init__(self, guard: ScopeGuard, cookies: dict[str, str] | None = None,
                 headers: dict[str, str] | None = None, timeout: float | None = None):
        self.guard = guard
        base_headers = {"User-Agent": settings.safety.user_agent}
        base_headers.update(headers or {})
        # Redirects followed manually so each hop is scope-checked.
        self.client = httpx.AsyncClient(
            follow_redirects=False, verify=False, headers=base_headers, cookies=cookies,
            timeout=timeout or settings.safety.default_timeout_s,
        )

    async def close(self) -> None:
        await self.client.aclose()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.close()

    async def request(self, method: str, url: str, *, params: dict | None = None,
                      data: dict | None = None, json_body: Any = None,
                      headers: dict | None = None, active: bool = False,
                      note: str | None = None, max_redirects: int = 5,
                      store: bool = True) -> Exchange:
        method = method.upper()
        if params:
            url = str(httpx.URL(url).copy_merge_params(params))
        self.guard.check(method, url, active=active)
        req_body = None
        if data is not None:
            req_body = str(httpx.QueryParams(data))
        elif json_body is not None:
            import json as _json
            req_body = _json.dumps(json_body)
        ex = Exchange(id=db.new_id(), method=method, url=url,
                      request_headers={**dict(self.client.headers), **(headers or {})},
                      request_body=req_body, note=note)
        cur_method, cur_url = method, url
        start = time.perf_counter()
        try:
            for _ in range(max_redirects + 1):
                await self.guard.acquire()
                resp = await self.client.request(cur_method, cur_url, data=data, json=json_body,
                                                 headers=headers)
                if resp.is_redirect and "location" in resp.headers:
                    nxt = urljoin(cur_url, resp.headers["location"])
                    ex.redirects.append({"status": resp.status_code, "from": cur_url, "to": nxt})
                    ok, reason = self.guard.in_scope(nxt)
                    if not ok:
                        ex.redirects[-1]["blocked"] = reason
                        audit("redirect_blocked", url=nxt, reason=reason)
                        break
                    if resp.status_code in (301, 302, 303):
                        cur_method, data, json_body = "GET", None, None
                    self.guard.check(cur_method, nxt, active=active)
                    cur_url = nxt
                    continue
                break
            ex.elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
            ex.status = resp.status_code
            ex.response_headers = {k.lower(): v for k, v in resp.headers.items()}
            ex.body = resp.text[: settings.safety.max_body_bytes]
            if cur_url != url:
                ex.url = cur_url
        except httpx.HTTPError as e:
            ex.elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
            ex.error = f"{type(e).__name__}: {e}"
        audit("request", inv=self.guard.investigation_id, method=method, url=url,
              status=ex.status, active=active, ms=ex.elapsed_ms)
        if store:
            self._store(ex)
        return ex

    def _store(self, ex: Exchange) -> None:
        db.insert("http_exchanges", {
            "id": ex.id, "investigation_id": self.guard.investigation_id, "method": ex.method,
            "url": ex.url, "request_headers": ex.request_headers, "request_body": ex.request_body,
            "status": ex.status, "response_headers": ex.response_headers,
            "response_body": ex.body[:STORED_BODY_LIMIT], "elapsed_ms": ex.elapsed_ms,
            "redirects": ex.redirects, "error": ex.error, "note": ex.note,
            "created_at": db.now_iso(),
        })


# ---------- passive parsing helpers (no network) ----------

def extract_forms(html: str, page_url: str) -> list[FormInfo]:
    soup = BeautifulSoup(html, "lxml")
    forms = []
    for f in soup.find_all("form"):
        inputs = []
        for el in f.find_all(["input", "textarea", "select"]):
            name = el.get("name")
            if not name:
                continue
            inputs.append({"name": name, "type": (el.get("type") or el.name).lower(),
                           "value": el.get("value", ""), "pattern": el.get("pattern", "")})
        forms.append(FormInfo(action=urljoin(page_url, f.get("action") or page_url),
                              method=(f.get("method") or "GET").upper(), inputs=inputs))
    return forms


def extract_links(html: str, page_url: str) -> list[str]:
    soup = BeautifulSoup(html, "lxml")
    out = []
    for tag, attr in (("a", "href"), ("form", "action"), ("script", "src"), ("iframe", "src")):
        for el in soup.find_all(tag):
            v = el.get(attr)
            if v and not v.startswith(("javascript:", "mailto:", "tel:", "#", "data:")):
                out.append(urljoin(page_url, v).split("#")[0])
    return list(dict.fromkeys(out))


def query_params(url: str) -> list[str]:
    return [k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]


SECURITY_HEADERS = ["content-security-policy", "x-content-type-options", "x-frame-options",
                    "strict-transport-security", "referrer-policy"]


def header_observations(ex: Exchange) -> dict[str, Any]:
    h = ex.response_headers
    return {
        "missing_security_headers": [x for x in SECURITY_HEADERS if x not in h],
        "csp": h.get("content-security-policy"),
        "server": h.get("server"),
        "x_powered_by": h.get("x-powered-by"),
        "set_cookie_flags": h.get("set-cookie"),
    }


def compare(a: Exchange, b: Exchange) -> dict[str, Any]:
    """Structural diff of two responses (used for boolean / authorization comparisons)."""
    la, lb = len(a.body), len(b.body)
    from difflib import SequenceMatcher
    ratio = SequenceMatcher(None, a.body[:20000], b.body[:20000]).quick_ratio() if (la or lb) else 1.0
    return {"status_a": a.status, "status_b": b.status, "len_a": la, "len_b": lb,
            "len_delta": lb - la, "similarity": round(ratio, 4),
            "time_a_ms": a.elapsed_ms, "time_b_ms": b.elapsed_ms}
