"""Local LLM client (Ollama). Interprets collected evidence; never asserts a vulnerability
on its own. Degrades gracefully: if Ollama is down, analysis returns a clear 'unavailable' note
and the rest of the pipeline continues with rule-based results.
"""
from __future__ import annotations

import json
from typing import Any

import httpx

from backend.config import settings

SYSTEM_PROMPT = """You are the analysis component of VulnHunter AI, an authorized web security
investigation tool. You interpret EVIDENCE that other components collected (HTTP observations,
skill findings, retrieved public reports, an ML hint). You do NOT run tools yourself.

Hard rules:
- Evidence-based only. Never claim a vulnerability is "confirmed" unless the observations contain
  strong, reproducible technical proof. Prefer "potential" or "not detected" when unsure.
- An ML prediction is a hint, a similar public report is context, your own opinion is not proof.
- Be concise and technical. Map each conclusion to the observation ids that support it.
Respond ONLY with minified JSON of the form:
{"assessment":"confirmed|potential|false_positive|not_detected",
 "confidence":0.0-1.0,"reasoning":"...","key_evidence":["id",...],
 "caveats":"...","recommended_manual_checks":["..."]}"""


def available() -> bool:
    if not settings.llm.enabled:
        return False
    try:
        with httpx.Client(base_url=settings.llm.base_url, timeout=3) as c:
            return c.get("/api/tags").status_code == 200
    except httpx.HTTPError:
        return False


def status() -> dict[str, Any]:
    info = {"enabled": settings.llm.enabled, "provider": settings.llm.provider,
            "model": settings.llm.model, "base_url": settings.llm.base_url, "available": False,
            "models_present": []}
    try:
        with httpx.Client(base_url=settings.llm.base_url, timeout=3) as c:
            r = c.get("/api/tags")
            if r.status_code == 200:
                info["available"] = True
                info["models_present"] = [m["name"] for m in r.json().get("models", [])]
    except httpx.HTTPError:
        pass
    return info


def analyze(prompt: str) -> dict[str, Any]:
    """Call the model and parse its JSON verdict. Returns a dict with an 'error' key on failure."""
    if not settings.llm.enabled:
        return {"assessment": "unavailable", "reasoning": "LLM disabled in config", "error": "disabled"}
    payload = {
        "model": settings.llm.model,
        "prompt": prompt,
        "system": SYSTEM_PROMPT,
        "stream": False,
        "format": "json",
        "keep_alive": settings.llm.keep_alive,
        "options": {"temperature": settings.llm.temperature, "num_ctx": settings.llm.num_ctx},
    }
    try:
        with httpx.Client(base_url=settings.llm.base_url, timeout=settings.llm.timeout_s) as c:
            r = c.post("/api/generate", json=payload)
            r.raise_for_status()
            raw = r.json().get("response", "").strip()
    except httpx.HTTPError as e:
        return {"assessment": "unavailable", "reasoning": f"LLM call failed: {e}",
                "error": str(e)}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {"assessment": "unavailable", "reasoning": "LLM returned non-JSON output",
                "raw": raw[:1000], "error": "parse"}
    data.setdefault("assessment", "potential")
    data.setdefault("confidence", 0.0)
    return data


def build_prompt(skill_title: str, target: dict, observations: list[dict],
                 rag: list[dict], ml: list[dict]) -> str:
    def trim(lst, n):
        return lst[:n]
    obs_lines = [
        {"kind": o["kind"], "endpoint": o["endpoint"], "param": o["parameter"],
         "strength": o["strength"], "detail": o["detail"][:300],
         "evidence_ids": o["evidence_ids"], "fp_checks": o["false_positive_checks"]}
        for o in trim(observations, 25)
    ]
    rag_lines = [{"title": r["title"], "source": r["source"], "similarity": r["similarity"],
                  "synthetic": r["is_synthetic"]} for r in trim(rag, 5)]
    ml_lines = [{"text": m["text"][:140], "prediction": m["prediction"]} for m in trim(ml, 10)]
    return (
        f"SKILL: {skill_title}\n"
        f"TARGET: {target.get('base_url')} (environment: {target.get('environment')})\n\n"
        f"OBSERVATIONS (from HTTP engine + skill, with evidence ids):\n{json.dumps(obs_lines, indent=1)}\n\n"
        f"RETRIEVED PUBLIC REPORTS (context only, NOT proof):\n{json.dumps(rag_lines, indent=1)}\n\n"
        f"ML HINTS (not proof):\n{json.dumps(ml_lines, indent=1)}\n\n"
        "Produce your JSON verdict. Only call something 'confirmed' if an observation has "
        "strength 'strong' and reproducibility; otherwise 'potential' or 'not_detected'."
    )
