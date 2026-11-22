"""XSS Skill: reflected / stored (opt-in, local labs) / DOM-based indicators.

Probes are harmless canaries: a unique alphanumeric marker, optionally wrapped with
the characters needed to break out of a context (< > " ') and an inert custom tag
<vhNNNN>. No script is ever executed against the target.
"""
from __future__ import annotations

import re
import secrets
from urllib.parse import parse_qsl, urlsplit

from bs4 import BeautifulSoup, Comment

from backend.core.scope_manager import BudgetExceeded, InvestigationStopped, ScopeViolation
from backend.core.skill_base import MEDIUM, NEGATIVE, STRONG, WEAK, BaseSkill, InvestigationContext, Observation
from backend.scanner.http_analyzer import Exchange

DOM_SOURCES = r"(location\.(hash|search|href)|document\.(URL|documentURI|referrer|cookie)|window\.name|postMessage)"
DOM_SINKS = r"(\.innerHTML\s*=|\.outerHTML\s*=|document\.write(ln)?\(|insertAdjacentHTML\(|\beval\(|setTimeout\(\s*['\"`]|new Function\(|\$\([^)]*\)\.html\(|bypassSecurityTrust\w+\()"
SCRIPT_RE = re.compile(r"<script[^>]*>(.*?)</script>", re.S | re.I)


def _marker() -> str:
    return "vh" + secrets.token_hex(4)


_URL_NAME = re.compile(r"\b(url|uri|website|web_?site|site|homepage|home_?page|link|blog)\b", re.I)
_EMAIL_NAME = re.compile(r"\b(e?mail)\b", re.I)


def _is_url_field(inp: dict) -> bool:
    """A form field that must hold an http(s) URL — by type, by name, or by an http pattern."""
    if inp.get("type") == "url":
        return True
    if _URL_NAME.search(inp.get("name", "")):
        return True
    pat = inp.get("pattern", "") or ""
    return "http" in pat.lower()


def classify_context(body: str, marker: str) -> list[dict]:
    """Return every reflection of `marker` with its HTML context and surviving chars."""
    out = []
    soup = BeautifulSoup(body, "lxml")
    for s in soup.find_all("script"):
        if marker in (s.string or ""):
            out.append({"context": "script"})
    for c in soup.find_all(string=lambda t: isinstance(t, Comment)):
        if marker in c:
            out.append({"context": "html_comment"})
    for el in soup.find_all(True):
        for attr, val in el.attrs.items():
            v = " ".join(val) if isinstance(val, list) else str(val)
            if marker in v:
                ctx = "attribute_url" if attr in ("href", "src", "action", "formaction") else \
                      "attribute_event" if attr.startswith("on") else "attribute"
                out.append({"context": ctx, "tag": el.name, "attr": attr})
    for t in soup.find_all(string=True):
        if marker in t and t.parent.name not in ("script", "style") and not isinstance(t, Comment):
            out.append({"context": "html_text", "tag": t.parent.name})
    if not out and marker in body:
        out.append({"context": "raw/non-html"})
    return out


def surviving_chars(body: str, marker: str) -> dict[str, bool]:
    """Check which break-out characters come back unencoded next to the marker."""
    res = {}
    for name, ch in (("lt", "<"), ("gt", ">"), ("dquote", '"'), ("squote", "'")):
        res[name] = (marker + ch) in body or (ch + marker) in body
    return res


class Skill(BaseSkill):
    name = "xss"
    title = "Cross-Site Scripting"

    async def investigate(self, ctx: InvestigationContext) -> list[Observation]:
        obs: list[Observation] = []
        ctx.log("info", "XSS: passive analysis of fetched pages (DOM sources/sinks, CSP, existing reflections)")
        obs += await self._passive(ctx)
        if not ctx.active:
            ctx.log("warn", "XSS: active testing not authorized -> reflection probes skipped")
            return obs
        max_points = int(ctx.options.get("max_injection_points", 25))
        points = self._injection_points(ctx)[:max_points]
        ctx.log("info", f"XSS: probing {len(points)} injection point(s) with inert canaries")
        for method, url, param, base_params in points:
            try:
                obs += await self._probe_reflection(ctx, method, url, param, base_params)
            except ScopeViolation as e:
                ctx.log("warn", f"XSS: blocked {url}: {e}")
            except (BudgetExceeded, InvestigationStopped) as e:
                ctx.log("warn", f"XSS: stopping probes: {e}")
                break
        allow_stored = ctx.options.get("allow_stored") or ctx.target.get("environment") == "local"
        if allow_stored:
            try:
                obs += await self._stored(ctx)
            except ScopeViolation as e:
                ctx.log("warn", f"XSS: stored test blocked: {e}")
            except (BudgetExceeded, InvestigationStopped):
                pass
        else:
            ctx.log("info", "XSS: stored test skipped (set allow_stored or use a local target; it persists data)")
        if ctx.options.get("browser_verify", True):
            try:
                obs += await self._browser_verify(ctx, obs)
            except (BudgetExceeded, InvestigationStopped):
                pass
        return obs

    # ---------- real-browser DOM/execution confirmation (Playwright) ----------
    def _account_browser_auth(self, ctx):
        """Build (headers, cookies_list) for Playwright from the first test account, if any."""
        accounts = ctx.target.get("test_accounts") or []
        if not accounts:
            return None, None
        a = accounts[0]
        headers = dict(a.get("headers") or {})
        if a.get("bearer"):
            headers["Authorization"] = f"Bearer {a['bearer']}"
        cookies = [{"name": k, "value": v, "url": ctx.target["base_url"]}
                   for k, v in (a.get("cookies") or {}).items()]
        return (headers or None), (cookies or None)

    async def _browser_verify(self, ctx: InvestigationContext, obs: list[Observation]) -> list[Observation]:
        from urllib.parse import urlencode, urlsplit, parse_qsl
        from backend.scanner import browser_verifier as bv
        if not bv.available():
            ctx.log("warn", "XSS: browser verification unavailable (Playwright/Chromium not installed)")
            return []
        guard = ctx.http.guard
        headers, cookies = self._account_browser_auth(ctx)
        payloads = self.meta["rules"].get("browser_payloads") or None
        # Build candidate URL templates (must contain {xss}); de-duplicate.
        templates: list[tuple[str, str | None]] = []
        seen = set()

        def add(tpl, param):
            if guard.in_scope(tpl.replace("{xss}", "x"))[0] and tpl not in seen:
                seen.add(tpl)
                templates.append((tpl, param))

        for raw in ctx.options.get("dom_urls", []):  # explicit DOM routes, e.g. .../#/search?q={xss}
            add(raw if "{xss}" in raw else raw.rstrip("/") + "{xss}", None)
        # Auto: reuse GET injection points (inject into each param), skip ones already confirmed strong.
        confirmed = {(o.endpoint.split("?")[0], o.parameter) for o in obs
                     if o.strength == STRONG and o.kind.endswith("html_injection")}
        for method, url, param, base in self._injection_points(ctx):
            if method != "GET" or (url.split("?")[0], param) in confirmed:
                continue
            q = dict(base)
            q[param] = "{xss}"
            tpl = url.split("?")[0] + "?" + urlencode(q).replace("%7Bxss%7D", "{xss}")
            add(tpl, param)

        cap = int(ctx.options.get("max_browser_checks", 12))
        templates = templates[:cap]
        if not templates:
            return []
        ctx.log("info", f"XSS: browser-verifying {len(templates)} candidate(s) in headless Chromium")

        def _budget(tpl):
            if guard.stopped:
                return False
            try:
                guard.check("GET", tpl.replace("{xss}", "x"))
            except Exception:
                return False
            guard.requests_used += 1
            return True

        results = await bv.verify_many(templates, headers=headers, cookies=cookies, payloads=payloads,
                                       timeout_ms=int(ctx.options.get("browser_timeout_ms", 7000)),
                                       max_payloads=int(ctx.options.get("browser_max_payloads", 5)),
                                       on_check=_budget)
        out = []
        for res in results:
            if res.confirmed:
                ctx.log("info", f"XSS: CONFIRMED execution via {res.channel} at {res.url}")
                out.append(Observation(self.name, "xss_executed_browser", res.url, "GET", res.param, STRONG,
                                       f"Injected JavaScript executed in a real browser: our unique token "
                                       f"was observed via the '{res.channel}' channel using payload "
                                       f"{res.payload!r}. This confirms XSS (including DOM-based) with "
                                       "proof of script execution, not just reflection.",
                                       [], {"channel": res.channel, "payload": res.payload,
                                            "url": res.url, "verifier": "playwright-chromium"},
                                       ["unique per-attempt token proves our code ran",
                                        "executed in a rendered page, not inferred from the response"]))
        if not out:
            ctx.log("info", "XSS: browser verification did not observe script execution on candidates")
        return out

    # ---------- stored XSS ----------
    async def _stored(self, ctx: InvestigationContext) -> list[Observation]:
        """Submit an inert marker element through POST forms, then re-fetch render pages to see if
        it persists AND parses as HTML. Persists data, so it is gated to local/authorized targets."""
        forms = [f for f in ctx.discovery.forms if f.method == "POST"
                 and any(i["type"] in ("text", "textarea", "search", "email", "url", "") for i in f.inputs)]
        if not forms:
            return []
        ctx.log("info", f"XSS: stored-XSS test on {len(forms)} POST form(s) with inert markers")
        # pages we will re-fetch to look for persistence
        render_urls = list(dict.fromkeys(
            [ctx.target["base_url"]] +
            [e.url for e in ctx.discovery.endpoints if e.method == "GET"][:12]))
        obs = []
        for f in forms[: int(ctx.options.get("max_stored_forms", 6))]:
            marker = _marker()
            tag = f"{marker}s"
            payload = f"{marker}<{tag}>"
            data = {}
            for i in f.inputs:
                t = i["type"]
                if t in ("submit", "button", "file"):
                    continue
                # Give url/email fields valid-looking values so strict server-side validation
                # does not reject the whole submission (e.g. a comment form with a "website"
                # field); inject the inert marker only into the remaining free-text fields.
                # A field counts as URL-like by its type, its name, or an http(s) pattern
                # attribute (PortSwigger's website field is type="text" pattern="(http:|https:).+").
                if _is_url_field(i):
                    data[i["name"]] = "https://example.com/"
                elif t == "email" or _EMAIL_NAME.search(i["name"]):
                    data[i["name"]] = "test@example.com"
                elif t in ("text", "textarea", "search", ""):
                    data[i["name"]] = payload
                else:
                    data[i["name"]] = i.get("value") or "1"
            submit = await ctx.http.request("POST", f.action, data=data, active=True, note="xss stored submit")
            # Look for persistence in the submit response and across render pages.
            pages = [(f.action, submit)]
            for u in render_urls:
                if u == f.action:
                    continue
                pages.append((u, await ctx.http.request("GET", u, note="xss stored render")))
            for url, ex in pages:
                if ex.error or marker not in ex.body:
                    continue
                parsed = "html" in ex.content_type and BeautifulSoup(ex.body, "lxml").find(tag) is not None
                where = "the submitted page" if url == f.action else url
                if parsed:
                    obs.append(Observation(self.name, "stored_html_injection", url, "GET", None, STRONG,
                                           f"An inert element submitted via {f.action} persists and is "
                                           f"parsed as real HTML when rendering {where}. Stored XSS.",
                                           [submit.id, ex.id], {"form": f.action, "render": url},
                                           ["unique marker element parsed as HTML after a separate fetch",
                                            "data persisted server-side between request and render"]))
                    break
                else:
                    obs.append(Observation(self.name, "stored_reflection_encoded", url, "GET", None, NEGATIVE,
                                           f"Marker submitted via {f.action} persists on {where} but is "
                                           "encoded/escaped (stored safely).", [submit.id, ex.id], {}, []))
        return obs

    # ---------- injection points ----------
    def _injection_points(self, ctx: InvestigationContext):
        pts, seen = [], set()
        for ep in ctx.discovery.endpoints:
            if ep.method != "GET":
                continue
            q = dict(parse_qsl(urlsplit(ep.url).query, keep_blank_values=True))
            base = ep.url.split("?")[0]
            for p in ep.params:
                key = ("GET", base, p)
                if key not in seen:
                    seen.add(key)
                    pts.append(("GET", base, p, q))
        for f in ctx.discovery.forms:
            fields = {i["name"]: i.get("value") or "test" for i in f.inputs
                      if i["type"] not in ("submit", "button", "file", "hidden", "password")}
            hidden = {i["name"]: i.get("value", "") for i in f.inputs if i["type"] == "hidden"}
            for p in fields:
                key = (f.method, f.action, p)
                if key in seen:
                    continue
                if f.method != "GET" and not ctx.options.get("allow_form_posts"):
                    continue
                seen.add(key)
                pts.append((f.method, f.action, p, {**hidden, **fields}))
        for p in ctx.options.get("extra_parameters", []):
            pts.append(("GET", ctx.target["base_url"], p, {}))
        return pts

    async def _send(self, ctx, method, url, params, note) -> Exchange:
        if method == "GET":
            return await ctx.http.request("GET", url, params=params, active=True, note=note)
        return await ctx.http.request("POST", url, data=params, active=True, note=note)

    async def _probe_reflection(self, ctx, method, url, param, base_params) -> list[Observation]:
        # Step 1: plain alphanumeric marker -> is the value reflected at all?
        m1 = _marker()
        ex1 = await self._send(ctx, method, url, {**base_params, param: m1}, f"xss reflection {param}")
        if ex1.error or m1 not in ex1.body:
            return []
        contexts = classify_context(ex1.body, m1)
        ct = ex1.content_type
        # Step 2: break-out characters + inert custom tag.
        m2 = _marker()
        tag = f"{m2}x"
        probe = f"{m2}'\"<{tag}>"
        ex2 = await self._send(ctx, method, url, {**base_params, param: probe}, f"xss context probe {param}")
        chars = surviving_chars(ex2.body, m2)
        tag_parsed = "html" in ex2.content_type and BeautifulSoup(ex2.body, "lxml").find(tag) is not None
        csp = ex2.response_headers.get("content-security-policy")
        ctx_names = sorted({c["context"] for c in contexts})
        fp_checks = [
            f"content-type={ct or 'n/a'}",
            "value reflected verbatim with unique marker (not coincidental)",
            f"CSP present: {bool(csp)}",
        ]
        data = {"contexts": contexts, "surviving_chars": chars, "tag_parsed": tag_parsed,
                "csp": csp, "probe": probe, "reflection_marker": m1}
        ev = [ex1.id, ex2.id]
        kind_prefix = "stored_" if method != "GET" else "reflected_"
        if tag_parsed:
            return [Observation(self.name, kind_prefix + "html_injection", url, method, param, STRONG,
                                f"Injected element <{tag}> was parsed as a real HTML element in "
                                f"context(s) {ctx_names}; < and > returned unencoded. "
                                + ("A CSP header may limit script execution." if csp else "No CSP header."),
                                ev, data, fp_checks)]
        breakout = (
            ("attribute" in " ".join(ctx_names) and (chars["dquote"] or chars["squote"]))
            or ("script" in ctx_names and (chars["squote"] or chars["dquote"] or chars["lt"]))
            or "attribute_event" in ctx_names or "attribute_url" in ctx_names
        )
        if breakout:
            return [Observation(self.name, kind_prefix + "context_breakout", url, method, param, MEDIUM,
                                f"Value reflected in {ctx_names} and context-breaking characters "
                                f"{[k for k, v in chars.items() if v]} were not encoded. Exploitability "
                                "must be verified manually in a browser.", ev, data, fp_checks)]
        if "html" not in ct:
            return [Observation(self.name, "reflection_non_html", url, method, param, WEAK,
                                f"Value reflected in a non-HTML response ({ct}); browsers will not render "
                                "it as HTML unless sniffing or a downstream client uses it unsafely.",
                                ev, data, fp_checks)]
        return [Observation(self.name, "reflection_encoded", url, method, param, NEGATIVE,
                            f"Value reflected in {ctx_names} but special characters were encoded/filtered.",
                            ev, data, fp_checks)]

    # ---------- passive ----------
    async def _passive(self, ctx: InvestigationContext) -> list[Observation]:
        from backend import db
        obs = []
        rows = db.query("SELECT id,url,response_headers,response_body,request_body FROM http_exchanges "
                        "WHERE investigation_id=? AND note='discovery'", (ctx.investigation_id,))
        csp_missing_pages = []
        for r in rows:
            body = r["response_body"] or ""
            headers = r["response_headers"] or {}
            ct = headers.get("content-type", "")
            if "html" in ct and "content-security-policy" not in headers:
                csp_missing_pages.append(r["url"])
            scripts = SCRIPT_RE.findall(body) if "html" in ct else ([body] if "javascript" in ct else [])
            for js in scripts:
                src = re.search(DOM_SOURCES, js)
                sink = re.search(DOM_SINKS, js)
                if src and sink:
                    snippet = js[max(0, sink.start() - 120): sink.end() + 120].strip()
                    obs.append(Observation(self.name, "dom_source_sink", r["url"], "GET", None, WEAK,
                                           f"Script reads attacker-influenced source '{src.group(0)}' and uses "
                                           f"sink '{sink.group(0)}'. Data flow between them is not proven.",
                                           [r["id"]], {"snippet": snippet[:400]},
                                           ["static pattern match only; requires manual data-flow review"]))
            # existing query values reflected (no new input sent)
            for k, v in parse_qsl(urlsplit(r["url"]).query):
                if len(v) >= 4 and v in body and "html" in ct:
                    obs.append(Observation(self.name, "existing_param_reflected", r["url"], "GET", k, WEAK,
                                           f"Existing value of parameter '{k}' appears in the HTML response.",
                                           [r["id"]], {}, ["value may legitimately appear elsewhere on the page"]))
        if csp_missing_pages:
            obs.append(Observation(self.name, "missing_csp", ctx.target["base_url"], "GET", None, WEAK,
                                   f"{len(csp_missing_pages)} HTML page(s) without Content-Security-Policy "
                                   "(defence-in-depth missing; not a vulnerability by itself).",
                                   [], {"pages": csp_missing_pages[:20]}, []))
        return obs
