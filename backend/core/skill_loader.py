"""Loads an independent Skill package from backend/skills/<name>/.

A Skill package contains:
  SKILL.md               methodology (human + LLM readable)
  rules/rules.json       security rules, evidence requirements, false-positive rules
  knowledge/*.md         curated knowledge base (also indexed into RAG)
  reports/sources.json   related public reports (attributed links)
  tests/                 test cases for the skill
  skill.py               class Skill(BaseSkill) implementing investigate()
"""
from __future__ import annotations

import importlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from backend.config import settings
from backend.core.skill_base import BaseSkill

AVAILABLE_SKILLS = ("xss", "sqli", "idor")


class SkillNotFound(Exception):
    pass


def _skill_dir(name: str) -> Path:
    if name not in AVAILABLE_SKILLS:
        raise SkillNotFound(f"unknown skill '{name}' (available: {', '.join(AVAILABLE_SKILLS)})")
    return settings.skills_dir / name


@lru_cache
def load_meta(name: str) -> dict[str, Any]:
    d = _skill_dir(name)
    rules = json.loads((d / "rules" / "rules.json").read_text(encoding="utf-8"))
    sources_file = d / "reports" / "sources.json"
    sources = json.loads(sources_file.read_text(encoding="utf-8")) if sources_file.exists() else []
    knowledge = {p.name: p.read_text(encoding="utf-8")
                 for p in sorted((d / "knowledge").glob("*.md"))}
    tests = sorted(p.name for p in (d / "tests").glob("*") if p.is_file())
    return {
        "name": name,
        "title": rules.get("title", name.upper()),
        "description": rules.get("description", ""),
        "skill_md": (d / "SKILL.md").read_text(encoding="utf-8"),
        "rules": rules,
        "rag_seed_query": rules.get("rag_seed_query", name),
        "knowledge": knowledge,
        "public_reports": sources,
        "test_cases": tests,
    }


def load_skill(name: str) -> BaseSkill:
    meta = load_meta(name)
    module = importlib.import_module(f"backend.skills.{name}.skill")
    return module.Skill(meta)


def list_skills() -> list[dict[str, Any]]:
    out = []
    for n in AVAILABLE_SKILLS:
        m = load_meta(n)
        out.append({"name": n, "title": m["title"], "description": m["description"],
                    "techniques": m["rules"].get("techniques", []),
                    "knowledge_files": list(m["knowledge"]), "public_reports": len(m["public_reports"]),
                    "requires_active": m["rules"].get("requires_active", True),
                    "options": m["rules"].get("options", {})})
    return out
