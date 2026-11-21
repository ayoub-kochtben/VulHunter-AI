"""Shared contract between the orchestrator and the independent Skills."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from backend.scanner.endpoint_discovery import DiscoveryResult
from backend.scanner.http_analyzer import HttpAnalyzer

# Evidence strength scale used by every Skill and by the correlation engine.
STRONG = "strong"      # reproducible technical proof on the target
MEDIUM = "medium"      # anomaly consistent with the vuln, not conclusive
WEAK = "weak"          # indicator / precondition only
NEGATIVE = "negative"  # test ran and showed the behaviour is safe


@dataclass
class Observation:
    skill: str
    kind: str                 # e.g. "reflection", "sql_error", "boolean_diff", "authz_bypass"
    endpoint: str
    method: str
    parameter: str | None
    strength: str
    detail: str
    evidence_ids: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    false_positive_checks: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        """Plain-text rendering used by the ML classifier and the LLM."""
        return f"{self.kind} {self.method} {self.endpoint} param={self.parameter}: {self.detail}"

    def to_dict(self) -> dict[str, Any]:
        d = self.__dict__.copy()
        d["text"] = self.text
        return d


@dataclass
class InvestigationContext:
    investigation_id: str
    target: dict[str, Any]
    http: HttpAnalyzer
    discovery: DiscoveryResult
    options: dict[str, Any]
    active: bool
    log: Callable[[str, str], None]           # (level, message)
    extra_http: dict[str, HttpAnalyzer] = field(default_factory=dict)  # e.g. IDOR accounts


class BaseSkill:
    name: str = ""
    title: str = ""

    def __init__(self, meta: dict[str, Any]):
        self.meta = meta

    async def investigate(self, ctx: InvestigationContext) -> list[Observation]:
        raise NotImplementedError

    def rag_query(self, observations: list[Observation]) -> str:
        """Build the RAG query from what was actually observed on the target."""
        base = self.meta.get("rag_seed_query", self.title)
        kinds = {o.kind for o in observations if o.strength != NEGATIVE}
        return base + (" " + " ".join(sorted(kinds)) if kinds else "")
