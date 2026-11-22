"""IDOR / Broken Object-Level Authorization Skill.

Method (requires two user-controlled test accounts, A and B):
  1. Find object-reference parameters (numeric/UUID ids in URLs, query, forms).
  2. As user A, capture the authorized response for A's own resource.
  3. As user B (and/or unauthenticated), request A's resource unchanged.
  4. If B receives A's object content with a success status, authorization is broken.

Only resources the user declares as owned by their OWN test accounts are compared.
No IDs are brute-forced beyond the declared test resources unless id_probe is enabled,
and then only within a tiny declared numeric neighbourhood.
"""
from __future__ import annotations

import re
from difflib import SequenceMatcher
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from backend.core.scope_manager import BudgetExceeded, InvestigationStopped, ScopeViolation
from backend.core.skill_base import MEDIUM, NEGATIVE, STRONG, WEAK, BaseSkill, InvestigationContext, Observation
from backend.scanner.http_analyzer import HttpAnalyzer

ID_PARAM_RE = re.compile(r"(id|uid|user|account|order|invoice|doc|file|number|no|pid|ref|key)",
                         re.I)
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def looks_like_ref(name: str, value: str) -> bool:
    if ID_PARAM_RE.search(name):
        return True
    return bool(value) and (value.isdigit() or UUID_RE.fullmatch(value) is not None)


def set_param(url: str, param: str, value: str) -> str:
    p = urlsplit(url)
    q = dict(parse_qsl(p.query, keep_blank_values=True))
    q[param] = value
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(q), p.fragment))


class Skill(BaseSkill):
    name = "idor"
    title = "Insecure Direct Object Reference"

    async def investigate(self, ctx: InvestigationContext) -> list[Observation]:
        accounts = ctx.target.get("test_accounts") or []
        if len(accounts) < 2 and not ctx.options.get("resources"):
            ctx.log("warn", "IDOR: needs two test accounts (A owns a resource, B is the attacker). "
                            "Running reference-exposure heuristics only.")
            return self._passive(ctx)
        if not ctx.active:
            ctx.log("warn", "IDOR: cross-account access test requires active authorization. Passive only.")
            return self._passive(ctx)
        return await self._cross_account(ctx, accounts)

    # ---------- passive heuristics ----------
    def _passive(self, ctx: InvestigationContext):
        obs, seen = [], set()
        for ep in ctx.discovery.endpoints:
            for p in ep.params:
                vals = dict(parse_qsl(urlsplit(ep.url).query))
                if looks_like_ref(p, vals.get(p, "")) and (ep.url.split("?")[0], p) not in seen:
                    seen.add((ep.url.split("?")[0], p))
                    obs.append(Observation(self.name, "object_reference_param", ep.url, ep.method, p, WEAK,
                                           f"Parameter '{p}' looks like a direct object reference. Whether "
                                           "access control is enforced cannot be told without two accounts.",
                                           [], {}, ["pattern-based; no authorization test performed"]))
        for m in re.finditer(r"/(\d{1,10})(?=/|$|\?)", " ".join(e.url for e in ctx.discovery.endpoints)):
            pass
        return obs

    # ---------- active cross-account test ----------
    async def _cross_account(self, ctx: InvestigationContext, accounts):
        obs = []
        owner = next((a for a in accounts if a.get("role", "owner") != "attacker"), accounts[0])
        attacker = next((a for a in accounts if a is not owner), None)
        http_owner = await self._client_for(ctx, owner)
        http_attacker = await self._client_for(ctx, attacker) if attacker else None
        http_anon = HttpAnalyzer(ctx.http.guard)
        try:
            resources = ctx.options.get("resources") or self._auto_resources(ctx)
            if not resources:
                ctx.log("warn", "IDOR: no owned resource URLs provided or discovered to compare.")
                return self._passive(ctx)
            ctx.log("info", f"IDOR: testing {len(resources)} owned resource(s) across accounts")
            for res in resources[: int(ctx.options.get("max_resources", 15))]:
                try:
                    obs += await self._test_resource(ctx, res, owner, http_owner, http_attacker, http_anon)
                except ScopeViolation as e:
                    ctx.log("warn", f"IDOR: blocked {res}: {e}")
                except (BudgetExceeded, InvestigationStopped) as e:
                    ctx.log("warn", f"IDOR: stopping: {e}")
                    break
            if ctx.options.get("id_probe"):
                try:
                    obs += await self._enumerate(ctx, resources, http_owner, http_attacker or http_anon)
                except (BudgetExceeded, InvestigationStopped):
                    pass
        finally:
            await http_anon.close()
            if http_owner is not ctx.http:
                await http_owner.close()
            if http_attacker:
                await http_attacker.close()
        return obs

    async def _enumerate(self, ctx, resources, http_owner, http_attacker):
        """Bounded object-reference enumeration: around a known owned numeric id, probe a small
        declared neighbourhood AS THE ATTACKER to find other users' accessible objects.
        Range is tiny and off by default (id_probe); never broad brute force."""
        rng = max(1, min(int(ctx.options.get("id_probe_range", 3)), 10))
        obs, probed = [], 0
        for res in resources:
            url = res["url"] if isinstance(res, dict) else res
            m = re.search(r"/(\d{1,9})(?=/|$|\?)", url)
            if not m:
                continue
            base_id = int(m.group(1))
            # attacker's view of its own id region baseline: the owner object as reference shape
            owner_ref = await http_owner.request("GET", url, active=True, note="idor enum owner-ref")
            if owner_ref.error or (owner_ref.status or 500) >= 400:
                continue
            accessible = []
            for nid in range(base_id - rng, base_id + rng + 1):
                if nid == base_id or nid < 0:
                    continue
                probe_url = url[:m.start(1)] + str(nid) + url[m.end(1):]
                if not ctx.http.guard.in_scope(probe_url)[0]:
                    continue
                ex = await http_attacker.request("GET", probe_url, active=True, note=f"idor enum id={nid}")
                probed += 1
                if ex.error:
                    continue
                looks_object = ex.status == owner_ref.status and (ex.status or 500) < 400 and \
                    SequenceMatcher(None, owner_ref.body[:8000], ex.body[:8000]).quick_ratio() >= 0.6
                if looks_object:
                    accessible.append({"id": nid, "status": ex.status, "ev": ex.id})
            if accessible:
                ids = [a["id"] for a in accessible]
                obs.append(Observation(self.name, "idor_enumeration", url, "GET",
                                       None, MEDIUM,
                                       f"As a non-owner, {len(accessible)} adjacent object id(s) {ids} under "
                                       f"the same path returned object-shaped responses (status "
                                       f"{accessible[0]['status']}). Likely enumerable IDOR; confirm each "
                                       "belongs to another user.", [owner_ref.id] + [a["ev"] for a in accessible],
                                       {"accessible_ids": ids, "range": rng},
                                       ["probed only a tiny declared neighbourhood",
                                        "responses matched the owner object's shape"]))
            if probed >= 2 * rng * len(resources):
                break
        return obs

    async def _client_for(self, ctx, account) -> HttpAnalyzer:
        if not account:
            return HttpAnalyzer(ctx.http.guard)
        cookies = account.get("cookies") or {}
        headers = account.get("headers") or {}
        if account.get("bearer"):
            headers = {**headers, "Authorization": f"Bearer {account['bearer']}"}
        return HttpAnalyzer(ctx.http.guard, cookies=cookies, headers=headers)

    def _auto_resources(self, ctx):
        res = []
        for ep in ctx.discovery.endpoints:
            vals = dict(parse_qsl(urlsplit(ep.url).query))
            if any(looks_like_ref(p, vals.get(p, "")) for p in ep.params) or "/" in urlsplit(ep.url).path:
                if ep.method == "GET" and re.search(r"/\d+|/[0-9a-f-]{36}", ep.url):
                    res.append({"url": ep.url, "param": None})
        return res[:15]

    async def _test_resource(self, ctx, res, owner, http_owner, http_attacker, http_anon):
        url = res["url"] if isinstance(res, dict) else res
        obs = []
        own = await http_owner.request("GET", url, active=True, note="idor owner-view")
        if own.error or (own.status or 500) >= 400:
            return obs  # owner cannot see it either -> nothing to compare
        signature = res.get("contains") if isinstance(res, dict) else None
        for label, client in (("attacker", http_attacker), ("unauthenticated", http_anon)):
            if client is None:
                continue
            other = await client.request("GET", url, active=True, note=f"idor {label}-view")
            if other.error:
                continue
            same = SequenceMatcher(None, own.body[:20000], other.body[:20000]).quick_ratio()
            leaked = (other.status == own.status and other.status < 400 and
                      (same >= 0.95 or (signature and signature in other.body)))
            if leaked:
                obs.append(Observation(self.name, "authz_bypass", url, "GET",
                                       res.get("param") if isinstance(res, dict) else None, STRONG,
                                       f"A {label} client received the same owner-only object "
                                       f"(status {other.status}, body similarity {same:.2f}"
                                       + (", declared marker present" if signature and signature in other.body else "")
                                       + "). Object-level authorization is not enforced.",
                                       [own.id, other.id],
                                       {"similarity": round(same, 3), "viewer": label,
                                        "owner_status": own.status, "viewer_status": other.status},
                                       ["owner could access the resource",
                                        "resource declared as owned by a different test account",
                                        "non-owner received equivalent content"]))
            elif other.status in (401, 403) or (other.status in (302, 303) and label == "unauthenticated"):
                obs.append(Observation(self.name, "authz_enforced", url, "GET", None, NEGATIVE,
                                       f"{label} client was denied (status {other.status}); access control "
                                       "appears enforced for this resource.", [own.id, other.id],
                                       {"viewer": label}, []))
            else:
                obs.append(Observation(self.name, "authz_inconclusive", url, "GET", None, WEAK,
                                       f"{label} client got status {other.status}, body similarity "
                                       f"{same:.2f}; neither clearly leaked nor clearly denied.",
                                       [own.id, other.id], {"similarity": round(same, 3)}, []))
        return obs
