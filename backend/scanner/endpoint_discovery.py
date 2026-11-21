"""In-scope endpoint discovery: bounded breadth-first GET crawl + passive extraction
of API-like paths from HTML/JS. Never leaves the ScopeGuard allowlist."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from backend.config import settings
from backend.core.scope_manager import BudgetExceeded, InvestigationStopped, ScopeViolation
from backend.scanner.http_analyzer import FormInfo, HttpAnalyzer, extract_forms, extract_links, query_params

API_PATH_RE = re.compile(r"""["'`](/(?:api|rest|v\d)/[A-Za-z0-9_\-./{}:]*)["'`]""")
STATIC_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff", ".woff2",
              ".ttf", ".eot", ".mp4", ".mp3", ".pdf", ".zip", ".map")


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    params: list[str] = field(default_factory=list)
    source: str = "crawl"
    status: int | None = None
    content_type: str = ""

    def to_dict(self):
        return self.__dict__.copy()


@dataclass
class DiscoveryResult:
    endpoints: list[Endpoint] = field(default_factory=list)
    forms: list[FormInfo] = field(default_factory=list)
    blocked: list[dict] = field(default_factory=list)
    pages_fetched: int = 0


async def discover(http: HttpAnalyzer, start_url: str, max_pages: int | None = None,
                   extra_urls: list[str] | None = None) -> DiscoveryResult:
    max_pages = max_pages or settings.safety.max_crawl_pages
    res = DiscoveryResult()
    seen: set[str] = set()
    queue = [start_url, *(extra_urls or [])]
    endpoints: dict[tuple[str, str], Endpoint] = {}

    def add_ep(url: str, method="GET", source="crawl", params=None, status=None, ct=""):
        base = url.split("?")[0]
        key = (method, base)
        ep = endpoints.get(key)
        p = params if params is not None else query_params(url)
        if ep is None:
            endpoints[key] = Endpoint(url=url, method=method, params=list(p), source=source,
                                      status=status, content_type=ct)
        else:
            ep.params = list(dict.fromkeys(ep.params + list(p)))
            if "?" in url and "?" not in ep.url:
                ep.url = url
            ep.status = ep.status or status

    while queue and res.pages_fetched < max_pages:
        url = queue.pop(0)
        norm = url.split("#")[0]
        if norm in seen:
            continue
        seen.add(norm)
        ok, reason = http.guard.in_scope(norm)
        if not ok:
            res.blocked.append({"url": norm, "reason": reason})
            continue
        if urlsplit(norm).path.lower().endswith(STATIC_EXT):
            continue
        try:
            ex = await http.request("GET", norm, note="discovery")
        except (ScopeViolation,) as e:
            res.blocked.append({"url": norm, "reason": str(e)})
            continue
        except (BudgetExceeded, InvestigationStopped):
            break
        res.pages_fetched += 1
        add_ep(ex.url, status=ex.status, ct=ex.content_type)
        if ex.error or not ex.body:
            continue
        ct = ex.content_type
        if "html" in ct:
            for f in extract_forms(ex.body, ex.url):
                res.forms.append(f)
                add_ep(f.action, method=f.method, source="form",
                       params=[i["name"] for i in f.inputs])
            for link in extract_links(ex.body, ex.url):
                if http.guard.in_scope(link)[0]:
                    if link.lower().split("?")[0].endswith(".js"):
                        queue.append(link)  # inspect JS for API paths
                    elif link.split("#")[0] not in seen:
                        queue.append(link)
                else:
                    res.blocked.append({"url": link, "reason": "out of scope (not fetched)"})
        if "javascript" in ct or "html" in ct:
            for m in API_PATH_RE.findall(ex.body)[:200]:
                api_url = urljoin(ex.url, m)
                if http.guard.in_scope(api_url)[0] and "{" not in m:
                    add_ep(api_url, source="js-reference")
    res.endpoints = list(endpoints.values())
    # dedupe blocked list
    res.blocked = list({b["url"]: b for b in res.blocked}.values())[:100]
    return res
