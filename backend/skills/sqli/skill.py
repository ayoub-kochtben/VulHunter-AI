"""SQL Injection Skill: error-based, boolean-based and (opt-in) time-based DETECTION.

Safety: probes only alter the WHERE-clause truth value or trigger a syntax error.
No stacked queries, no UNION extraction, no data reading or modification.
Probe templates live in rules/rules.json so this file stays logic-only.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

from backend.core.scope_manager import BudgetExceeded, InvestigationStopped, ScopeViolation
from backend.core.skill_base import MEDIUM, NEGATIVE, STRONG, WEAK, BaseSkill, InvestigationContext, Observation
from backend.scanner.http_analyzer import compare

# DBMS error signatures (public, used by many open-source scanners).
DB_ERRORS: dict[str, list[str]] = {
    "MySQL/MariaDB": [r"You have an error in your SQL syntax", r"mysql_fetch", r"MySqlException",
                      r"Warning.*\bmysqli?_", r"check the manual that corresponds to your (MySQL|MariaDB)"],
    "PostgreSQL": [r"PG::SyntaxError", r"PSQLException", r"unterminated quoted string at or near",
                   r"syntax error at or near", r"pg_query\(\)"],
    "Microsoft SQL Server": [r"Unclosed quotation mark after the character string",
                             r"Microsoft OLE DB Provider for SQL Server", r"SqlException", r"\[SQL Server\]"],
    "Oracle": [r"ORA-\d{5}", r"quoted string not properly terminated"],
    "SQLite": [r"SQLITE_ERROR", r"sqlite3\.OperationalError", r"SQLiteException",
               r"unrecognized token:", r"near \".*\": syntax error"],
    "Generic": [r"SQL syntax.*error", r"Syntax error in string in query expression",
                r"ODBC.*Driver", r"JDBC.*Exception", r"SequelizeDatabaseError"],
}
_COMPILED = {db: [re.compile(p, re.I) for p in pats] for db, pats in DB_ERRORS.items()}


def sql_errors(body: str) -> list[tuple[str, str]]:
    """Return (dbms, matched_message) for every database error signature in the body."""
    hits = []
    for db_name, pats in _COMPILED.items():
        for p in pats:
            m = p.search(body or "")
            if m:
                hits.append((db_name, m.group(0)[:160]))
    return hits


class Skill(BaseSkill):
    name = "sqli"
    title = "SQL Injection"

    def _probes(self):
        """Detection templates from rules.json; {v}=original value, {d}=delay seconds."""
        p = self.meta["rules"].get("probes", {})
        return (p.get("syntax_break", "'"), p.get("syntax_balanced", "''"),
                p.get("truth_true", ["{v}' AND '1'='1"]), p.get("truth_false", ["{v}' AND '1'='2"]),
                p.get("truth_true_numeric", ["{v} AND 1=1"]), p.get("truth_false_numeric", ["{v} AND 1=2"]),
                p.get("delay", {}), int(p.get("delay_seconds", 4)))

    async def investigate(self, ctx: InvestigationContext) -> list[Observation]:
        obs: list[Observation] = []
        obs += self._passive(ctx)
        if not ctx.active:
            ctx.log("warn", "SQLi: active testing not authorized -> only passive error analysis")
            return obs
        points = self._points(ctx)[: int(ctx.options.get("max_injection_points", 20))]
        ctx.log("info", f"SQLi: testing {len(points)} parameter(s) (error + boolean"
                        + (" + time" if ctx.options.get("time_based") else "") + ")")
        for method, url, param, base in points:
            try:
                obs += await self._test_param(ctx, method, url, param, base)
            except ScopeViolation as e:
                ctx.log("warn", f"SQLi: blocked {url}: {e}")
            except (BudgetExceeded, InvestigationStopped) as e:
                ctx.log("warn", f"SQLi: stopping: {e}")
                break
        return obs

    def _points(self, ctx):
        pts, seen = [], set()
        for ep in ctx.discovery.endpoints:
            if ep.method != "GET":
                continue
            q = dict(parse_qsl(urlsplit(ep.url).query, keep_blank_values=True))
            base = ep.url.split("?")[0]
            for p in ep.params:
                if ("GET", base, p) not in seen:
                    seen.add(("GET", base, p))
                    pts.append(("GET", base, p, q))
        for f in ctx.discovery.forms:
            if f.method != "GET" and not ctx.options.get("allow_form_posts"):
                continue
            vals = {i["name"]: i.get("value") or "1" for i in f.inputs
                    if i["type"] not in ("submit", "button", "file")}
            for i in f.inputs:
                if i["type"] in ("submit", "button", "file", "hidden"):
                    continue
                if (f.method, f.action, i["name"]) not in seen:
                    seen.add((f.method, f.action, i["name"]))
                    pts.append((f.method, f.action, i["name"], vals))
        for p in ctx.options.get("extra_parameters", []):
            pts.append(("GET", ctx.target["base_url"], p, {p: "1"}))
        return pts

    async def _send(self, ctx, method, url, params, note):
        if method == "GET":
            return await ctx.http.request("GET", url, params=params, active=True, note=note)
        return await ctx.http.request("POST", url, data=params, active=True, note=note)

    async def _test_param(self, ctx, method, url, param, base) -> list[Observation]:
        out: list[Observation] = []
        brk, balanced, t_tpl, f_tpl, t_num, f_num, delay_tpl, delay_s = self._probes()
        v = str(base.get(param) or "1")
        numeric = v.lstrip("-").isdigit()
        b1 = await self._send(ctx, method, url, {**base, param: v}, f"sqli baseline {param}")
        if b1.error:
            return out
        base_errors = sql_errors(b1.body)

        out += await self._error_based(ctx, method, url, param, base, v, b1, base_errors, brk, balanced)
        out += await self._boolean_based(ctx, method, url, param, base, v, b1, numeric,
                                         t_tpl, f_tpl, t_num, f_num)
        if ctx.options.get("time_based"):
            out += await self._time_based(ctx, method, url, param, base, v, b1, delay_tpl, delay_s)
        return out

    async def _error_based(self, ctx, method, url, param, base, v, b1, base_errors, brk, balanced):
        q1 = await self._send(ctx, method, url, {**base, param: v + brk}, f"sqli syntax {param}")
        new_err = [e for e in sql_errors(q1.body) if e not in base_errors]
        if new_err:
            q2 = await self._send(ctx, method, url, {**base, param: v + balanced}, f"sqli balanced {param}")
            still = [e for e in sql_errors(q2.body) if e not in base_errors]
            dbms = sorted({e[0] for e in new_err})
            strength = STRONG if not still else MEDIUM
            fp = ["error absent from baseline response",
                  f"balanced input {'removed' if not still else 'did NOT remove'} the error"]
            return [Observation(self.name, "sql_error", url, method, param, strength,
                                f"Syntax-breaking input triggers a database error ({', '.join(dbms)}): "
                                f"'{new_err[0][1]}'." + (" The error clears when the quote is balanced, "
                                "indicating the value is parsed as part of a SQL statement."
                                if not still else ""),
                                [b1.id, q1.id, q2.id], {"dbms": dbms, "errors": new_err}, fp)]
        if q1.status and b1.status and q1.status >= 500 > b1.status:
            return [Observation(self.name, "syntax_server_error", url, method, param, WEAK,
                                f"Syntax-breaking input changes status {b1.status} -> {q1.status} with no "
                                "recognisable SQL error text.", [b1.id, q1.id], {},
                                ["5xx may come from generic input validation, not SQL"])]
        return []

    async def _boolean_based(self, ctx, method, url, param, base, v, b1, numeric,
                             t_tpl, f_tpl, t_num, f_num):
        b2 = await self._send(ctx, method, url, {**base, param: v}, f"sqli baseline-repeat {param}")
        if compare(b1, b2)["similarity"] < 0.98:
            return [Observation(self.name, "unstable_baseline", url, method, param, NEGATIVE,
                                "Baseline response is dynamic; truth-value comparison skipped to avoid "
                                "false positives.", [b1.id, b2.id], {}, [])]
        templates = list(zip(t_tpl, f_tpl)) + (list(zip(t_num, f_num)) if numeric else [])
        for t_raw, f_raw in templates:
            tv, fv = t_raw.format(v=v), f_raw.format(v=v)
            ev, agree = [], 0
            last = {}
            for _ in range(2):  # require the differential to reproduce
                t = await self._send(ctx, method, url, {**base, param: tv}, f"sqli cond-A {param}")
                f = await self._send(ctx, method, url, {**base, param: fv}, f"sqli cond-B {param}")
                ev += [t.id, f.id]
                ct, cf = compare(b1, t), compare(b1, f)
                last = {"true_like_baseline": ct, "false_vs_baseline": cf}
                true_like = ct["similarity"] >= 0.97 and t.status == b1.status
                false_diff = cf["similarity"] < 0.95 or f.status != b1.status
                if true_like and false_diff:
                    agree += 1
            if agree == 2:
                return [Observation(self.name, "boolean_differential", url, method, param, STRONG,
                                    "A condition that should be true returns the baseline page while a "
                                    "condition that should be false returns a different page, reproducibly. "
                                    "This differential indicates the input affects the SQL query logic.",
                                    ev, last, ["differential reproduced twice",
                                               "baseline confirmed stable before testing"])]
        return []

    async def _time_based(self, ctx, method, url, param, base, v, b1, delay_tpl, delay_s):
        for dbms, tpl in delay_tpl.items():
            payload = tpl.format(v=v, d=delay_s)
            t = await self._send(ctx, method, url, {**base, param: payload}, f"sqli delay {param}")
            if t.error:
                continue
            if t.elapsed_ms >= delay_s * 1000 * 0.85 and b1.elapsed_ms < delay_s * 1000 * 0.5:
                confirm = await self._send(ctx, method, url, {**base, param: tpl.format(v=v, d=delay_s)},
                                           f"sqli delay-confirm {param}")
                if confirm.elapsed_ms >= delay_s * 1000 * 0.85:
                    return [Observation(self.name, "time_delay", url, method, param, MEDIUM,
                                        f"A {dbms} delay payload makes the response take "
                                        f"{t.elapsed_ms:.0f} ms vs baseline {b1.elapsed_ms:.0f} ms, "
                                        "reproducibly. Timing can be affected by load; verify manually.",
                                        [b1.id, t.id, confirm.id], {"dbms": dbms, "delay_s": delay_s},
                                        ["delay reproduced", "baseline timing well below threshold"])]
        return []

    def _passive(self, ctx: InvestigationContext):
        from backend import db
        obs = []
        rows = db.query("SELECT id,url,response_body FROM http_exchanges "
                        "WHERE investigation_id=? AND note='discovery'", (ctx.investigation_id,))
        for r in rows:
            errs = sql_errors(r["response_body"] or "")
            if errs:
                obs.append(Observation(self.name, "sql_error_passive", r["url"], "GET", None, MEDIUM,
                                       f"Page already exposes a database error ({errs[0][0]}): "
                                       f"'{errs[0][1]}'. Verbose DB errors aid SQLi and leak internals.",
                                       [r["id"]], {"errors": errs},
                                       ["error observed without sending any test input"]))
        return obs
