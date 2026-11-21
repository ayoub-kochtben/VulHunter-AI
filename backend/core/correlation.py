"""Evidence Correlation Engine.

Fuses, per (endpoint, parameter):
  1. HTTP/skill observations (primary, carry strength: strong/medium/weak/negative)
  2. OWASP ZAP findings (scanner alert — reviewed, not trusted blindly)
  3. RAG-retrieved public reports (context only)
  4. ML predictions (hint only)
  5. LLM analysis (interpretation only)
  6. Semgrep findings (supporting, when source provided)

Core principle encoded here: only sufficient TECHNICAL evidence (a strong, reproducible
observation on the target) can yield a "confirmed" status. Everything else is at most "potential".
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from backend.core.skill_base import MEDIUM, NEGATIVE, STRONG, WEAK, Observation

STATUS_CONFIRMED = "confirmed"
STATUS_POTENTIAL = "potential"
STATUS_FALSE_POSITIVE = "false_positive"
STATUS_NOT_DETECTED = "not_detected"

STRENGTH_WEIGHT = {STRONG: 1.0, MEDIUM: 0.55, WEAK: 0.25, NEGATIVE: 0.0}
SEVERITY = {"xss": "high", "sqli": "high", "idor": "high"}


@dataclass
class Finding:
    category: str
    title: str
    endpoint: str
    parameter: str | None
    status: str
    severity: str
    confidence: float
    evidence: list[dict] = field(default_factory=list)
    related_reports: list[dict] = field(default_factory=list)
    ml_prediction: dict | None = None
    sources: list[str] = field(default_factory=list)
    risk: str = ""
    remediation: str = ""

    def to_row(self, investigation_id: str):
        from backend import db
        return {"id": db.new_id(), "investigation_id": investigation_id, "category": self.category,
                "title": self.title, "endpoint": self.endpoint, "parameter": self.parameter,
                "status": self.status, "severity": self.severity, "confidence": self.confidence,
                "evidence": self.evidence, "related_reports": self.related_reports,
                "ml_prediction": self.ml_prediction, "sources": self.sources, "risk": self.risk,
                "remediation": self.remediation, "created_at": db.now_iso()}


REMEDIATION = {
    "xss": "Apply context-aware output encoding, enable template auto-escaping, validate input, and "
           "deploy a restrictive Content-Security-Policy. For DOM XSS use safe sinks and Trusted Types.",
    "sqli": "Use parameterized queries / prepared statements for every dynamic value, apply least-"
            "privilege database accounts, and return generic error messages.",
    "idor": "Enforce per-object authorization on every access (verify the principal owns/may access "
            "the specific object), deny by default, and centralize access-control decisions.",
}
RISK = {
    "xss": "Script execution in victims' browsers: session hijacking, account actions, data theft.",
    "sqli": "Potential database disclosure or authentication bypass depending on the query context.",
    "idor": "Unauthorized access to other users' objects (broken object-level authorization).",
}


def _best_status(observations: list[Observation]) -> tuple[str, float]:
    strengths = [o.strength for o in observations]
    if STRONG in strengths:
        return STATUS_CONFIRMED, max(0.8, max(STRENGTH_WEIGHT[s] for s in strengths))
    if MEDIUM in strengths:
        return STATUS_POTENTIAL, 0.55
    if WEAK in strengths:
        return STATUS_POTENTIAL, 0.3
    # only negatives present
    return STATUS_FALSE_POSITIVE, 0.1


def correlate(category: str, observations: list[Observation], *, rag: list[dict],
              ml_by_text: dict[str, dict], zap: list[dict] | None = None,
              llm: dict | None = None, semgrep: list[dict] | None = None,
              evidence_index: dict[str, dict] | None = None) -> list[Finding]:
    zap = zap or []
    semgrep = semgrep or []
    evidence_index = evidence_index or {}
    groups: dict[tuple[str, str | None], list[Observation]] = defaultdict(list)
    for o in observations:
        groups[(o.endpoint, o.parameter)].append(o)

    findings: list[Finding] = []
    for (endpoint, parameter), obs in groups.items():
        positive = [o for o in obs if o.strength != NEGATIVE]
        status, conf = _best_status(obs)
        if not positive and status == STATUS_FALSE_POSITIVE:
            # a clean negative result is informative but recorded as not_detected at endpoint level
            status = STATUS_NOT_DETECTED

        sources = ["http_analyzer"]
        evidence = []
        for o in obs:
            evidence.append({"kind": o.kind, "strength": o.strength, "detail": o.detail,
                             "evidence_ids": o.evidence_ids, "method": o.method,
                             "false_positive_checks": o.false_positive_checks,
                             "exchanges": [evidence_index.get(i) for i in o.evidence_ids
                                           if i in evidence_index]})

        # ---- ML (hint) ----
        ml_pred = None
        for o in positive:
            m = ml_by_text.get(o.text)
            if m:
                ml_pred = m
                sources.append("ml_classifier")
                break

        # ---- ZAP (reviewed) ----
        zap_hits = [z for z in zap if z.get("category") == category and
                    (not parameter or (z.get("param") in (parameter, "")) )and
                    _same_endpoint(z.get("url"), endpoint)]
        if zap_hits:
            sources.append("owasp_zap")
            evidence.append({"kind": "zap_alert", "strength": "medium",
                             "detail": f"ZAP flagged {len(zap_hits)} alert(s): "
                                       + "; ".join(f"{z['name']} (risk {z['risk']}/conf {z['confidence']})"
                                                   for z in zap_hits[:3]),
                             "evidence_ids": [], "exchanges": []})
            if status == STATUS_NOT_DETECTED:
                status, conf = STATUS_POTENTIAL, max(conf, 0.4)

        # ---- Semgrep (supporting) ----
        sg = [s for s in semgrep if s.get("category") == category]
        if sg:
            sources.append("semgrep")

        # ---- RAG (context only) ----
        reports = [{"title": r["title"], "url": r["url"], "source": r["source"],
                    "similarity": r["similarity"], "is_synthetic": r["is_synthetic"]}
                   for r in rag[:4]]

        # ---- LLM (interpretation; can only DOWNGRADE a non-strong claim or add caveats) ----
        if llm and llm.get("assessment") not in (None, "unavailable"):
            sources.append("llm")
            evidence.append({"kind": "llm_assessment", "strength": "context",
                             "detail": f"LLM: {llm.get('assessment')} (conf {llm.get('confidence')}) "
                                       f"- {str(llm.get('reasoning',''))[:300]}",
                             "evidence_ids": llm.get("key_evidence", []), "exchanges": []})
            # Guardrail: LLM cannot upgrade to confirmed without strong observation evidence.
            if status != STATUS_CONFIRMED and llm.get("assessment") == "confirmed":
                evidence.append({"kind": "guardrail", "strength": "context",
                                 "detail": "LLM suggested 'confirmed' but no strong reproducible "
                                           "observation exists; status kept as potential.",
                                 "evidence_ids": [], "exchanges": []})
            if status == STATUS_CONFIRMED and llm.get("assessment") in ("false_positive", "not_detected"):
                conf = min(conf, 0.75)  # record disagreement by softening confidence

        if status == STATUS_NOT_DETECTED and not zap_hits:
            continue  # don't emit a finding per clean endpoint; summarized separately

        title = _title(category, status, obs)
        findings.append(Finding(
            category=category, title=title, endpoint=endpoint, parameter=parameter,
            status=status, severity=SEVERITY.get(category, "medium"),
            confidence=round(conf, 3), evidence=evidence, related_reports=reports,
            ml_prediction=ml_pred, sources=list(dict.fromkeys(sources)),
            risk=RISK.get(category, ""), remediation=REMEDIATION.get(category, "")))

    findings.sort(key=lambda f: (f.status != STATUS_CONFIRMED, -f.confidence))
    return findings


def _title(category, status, obs: list[Observation]) -> str:
    strongest = max(obs, key=lambda o: STRENGTH_WEIGHT[o.strength])
    label = {"xss": "XSS", "sqli": "SQL Injection", "idor": "IDOR"}.get(category, category.upper())
    human = {STATUS_CONFIRMED: "Confirmed", STATUS_POTENTIAL: "Potential",
             STATUS_FALSE_POSITIVE: "Likely false positive", STATUS_NOT_DETECTED: "Not detected"}[status]
    return f"{human} {label}: {strongest.kind.replace('_', ' ')}"


def _same_endpoint(a: str | None, b: str | None) -> bool:
    if not a or not b:
        return False
    return a.split("?")[0].rstrip("/") == b.split("?")[0].rstrip("/")


def summarize(findings: list[Finding], negatives_count: int) -> dict[str, Any]:
    by_status = defaultdict(int)
    for f in findings:
        by_status[f.status] += 1
    return {"total_findings": len(findings), "by_status": dict(by_status),
            "confirmed": by_status[STATUS_CONFIRMED], "potential": by_status[STATUS_POTENTIAL],
            "endpoints_tested_clean": negatives_count,
            "highest_confidence": max((f.confidence for f in findings), default=0.0)}
