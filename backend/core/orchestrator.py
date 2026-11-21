"""Main AI Agent / orchestrator.

Flow per investigation:
  scope check -> load skill -> discovery (passive) -> skill.investigate (passive/active)
  -> optional ZAP -> optional Semgrep -> RAG retrieval -> ML predictions -> LLM interpretation
  -> correlation -> persist findings + summary.

Runs as an async task; progress and step log are written to the DB so the UI can poll.
A registry of live ScopeGuards lets the API's stop button abort an in-flight investigation.
"""
from __future__ import annotations

import asyncio
from typing import Any

from backend import db
from backend.core import correlation, llm
from backend.core.scope_manager import (BudgetExceeded, InvestigationStopped, ScopeGuard,
                                        ScopeViolation, audit)
from backend.core.skill_base import InvestigationContext, NEGATIVE
from backend.core.skill_loader import load_meta, load_skill
from backend.intelligence.ml import classifier
from backend.intelligence.rag import store as rag_store
from backend.scanner import semgrep_integration, zap_integration
from backend.scanner.endpoint_discovery import discover
from backend.scanner.http_analyzer import HttpAnalyzer

_ACTIVE_GUARDS: dict[str, ScopeGuard] = {}


def stop_investigation(investigation_id: str) -> bool:
    g = _ACTIVE_GUARDS.get(investigation_id)
    if g:
        g.stop()
        db.update("investigations", investigation_id, {"status": "stopping"})
        return True
    return False


def is_running(investigation_id: str) -> bool:
    return investigation_id in _ACTIVE_GUARDS


class Orchestrator:
    def __init__(self, investigation_id: str):
        self.id = investigation_id
        self.inv = db.get("investigations", investigation_id)
        self.target = db.get("targets", self.inv["target_id"])
        self.steps: list[dict] = []

    def _log(self, level: str, message: str, progress: int | None = None):
        self.steps.append({"ts": db.now_iso(), "level": level, "message": message})
        fields: dict[str, Any] = {"steps": self.steps}
        if progress is not None:
            fields["progress"] = progress
        db.update("investigations", self.id, fields)
        audit("step", inv=self.id, level=level, message=message)

    async def run(self):
        guard = ScopeGuard.from_target(self.target, investigation_id=self.id,
                                       active=self.inv["mode"] == "active")
        _ACTIVE_GUARDS[self.id] = guard
        db.update("investigations", self.id, {"status": "running", "progress": 2})
        http = HttpAnalyzer(guard)
        try:
            await self._run(guard, http)
            db.update("investigations", self.id, {"status": "completed", "progress": 100,
                                                  "finished_at": db.now_iso(),
                                                  "requests_used": guard.requests_used})
            self._log("info", "Investigation completed.", 100)
        except InvestigationStopped:
            db.update("investigations", self.id, {"status": "stopped", "finished_at": db.now_iso(),
                                                  "requests_used": guard.requests_used})
            self._log("warn", "Investigation stopped by user.")
        except (ScopeViolation, BudgetExceeded) as e:
            db.update("investigations", self.id, {"status": "completed", "error": str(e),
                                                  "finished_at": db.now_iso(),
                                                  "requests_used": guard.requests_used})
            self._log("warn", f"Halted by safety control: {e}")
        except Exception as e:  # noqa: BLE001 - surface any unexpected error to the UI
            db.update("investigations", self.id, {"status": "error", "error": repr(e),
                                                  "finished_at": db.now_iso()})
            self._log("error", f"Unexpected error: {e!r}")
        finally:
            await http.close()
            _ACTIVE_GUARDS.pop(self.id, None)

    async def _run(self, guard: ScopeGuard, http: HttpAnalyzer):
        skill_name = self.inv["skill"]
        meta = load_meta(skill_name)
        options = self.inv.get("options") or {}
        active = self.inv["mode"] == "active"
        self._log("info", f"Loaded skill '{skill_name}' ({meta['title']}). "
                          f"Mode: {'ACTIVE' if active else 'PASSIVE'}.", 5)

        # 1. Discovery
        self._log("info", "Discovering in-scope endpoints and forms...", 10)
        start = self.target["base_url"]
        discovery = await discover(http, start, extra_urls=options.get("seed_urls"))
        self._log("info", f"Discovery: {len(discovery.endpoints)} endpoint(s), "
                          f"{len(discovery.forms)} form(s), {discovery.pages_fetched} page(s) fetched, "
                          f"{len(discovery.blocked)} out-of-scope link(s) blocked.", 30)

        # 2. Skill investigation
        skill = load_skill(skill_name)
        ctx = InvestigationContext(investigation_id=self.id, target=self.target, http=http,
                                   discovery=discovery, options=options, active=active,
                                   log=lambda lvl, m: self._log(lvl, m))
        self._log("info", f"Running {meta['title']} investigation...", 35)
        observations = await skill.investigate(ctx)
        positives = [o for o in observations if o.strength != NEGATIVE]
        self._log("info", f"Skill produced {len(observations)} observation(s) "
                          f"({len(positives)} positive/suspicious).", 60)

        # 3. Optional ZAP
        zap_result = {"available": False, "alerts": []}
        if options.get("use_zap") and zap_integration.available():
            self._log("info", "Running OWASP ZAP passive scan...", 63)
            zap_result = zap_integration.passive_scan(self.target["base_url"])
            self._log("info", f"ZAP returned {len(zap_result.get('alerts', []))} alert(s).")

        # 4. Optional Semgrep
        semgrep_findings = []
        if options.get("source_path") and semgrep_integration.available():
            self._log("info", "Running Semgrep on provided source path...", 66)
            sg = semgrep_integration.scan_path(options["source_path"], category=skill_name)
            semgrep_findings = sg.get("findings", [])
            self._log("info", f"Semgrep returned {len(semgrep_findings)} relevant finding(s).")

        # 5. RAG retrieval (context)
        self._log("info", "Retrieving similar public reports (RAG)...", 70)
        rag_query = skill.rag_query(observations)
        rag_results = rag_store.search(skill_name, rag_query, include_synthetic=True)
        self._log("info", f"RAG retrieved {len(rag_results)} related report chunk(s).")

        # 6. ML predictions (hint)
        ml_by_text, ml_rows = {}, []
        if classifier.available():
            for o in positives[:40]:
                pred = classifier.predict(o.text)
                if pred:
                    ml_by_text[o.text] = pred
                    ml_rows.append({"text": o.text, "prediction": pred})
            self._log("info", f"ML classifier produced {len(ml_rows)} prediction(s).", 78)
        else:
            self._log("warn", "ML classifier unavailable; continuing without ML hints.", 78)

        # 7. LLM interpretation
        llm_analysis = {"assessment": "unavailable", "reasoning": "LLM not called"}
        if llm.available() and positives:
            self._log("info", "Asking local LLM to interpret the evidence...", 82)
            prompt = llm.build_prompt(meta["title"], self.target,
                                      [o.to_dict() for o in observations], rag_results, ml_rows)
            llm_analysis = await asyncio.to_thread(llm.analyze, prompt)
            self._log("info", f"LLM assessment: {llm_analysis.get('assessment')} "
                              f"(confidence {llm_analysis.get('confidence')}).", 88)
        elif not positives:
            self._log("info", "No positive observations; skipping LLM interpretation.", 88)
        else:
            self._log("warn", "LLM unavailable; using rule-based correlation only.", 88)

        # 8. Correlation
        self._log("info", "Correlating evidence into findings...", 92)
        evidence_index = self._evidence_index()
        findings = correlation.correlate(
            skill_name, observations, rag=rag_results, ml_by_text=ml_by_text,
            zap=zap_result.get("alerts", []), llm=llm_analysis, semgrep=semgrep_findings,
            evidence_index=evidence_index)
        negatives = sum(1 for o in observations if o.strength == NEGATIVE)
        for f in findings:
            db.insert("findings", f.to_row(self.id))
        summary = correlation.summarize(findings, negatives)

        db.update("investigations", self.id, {
            "rag_results": rag_results, "ml_predictions": ml_rows,
            "scanner_results": {"zap": zap_result, "semgrep": semgrep_findings},
            "llm_analysis": llm_analysis, "summary": summary})
        self._log("info", f"Findings: {summary['confirmed']} confirmed, {summary['potential']} "
                          f"potential, {negatives} negative check(s).", 96)

    def _evidence_index(self) -> dict[str, dict]:
        rows = db.query("SELECT id,method,url,status,elapsed_ms,request_body,note FROM http_exchanges "
                        "WHERE investigation_id=?", (self.id,))
        return {r["id"]: r for r in rows}


async def launch(investigation_id: str):
    await Orchestrator(investigation_id).run()
