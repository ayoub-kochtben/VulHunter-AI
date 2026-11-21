"""Optional Semgrep source-code analysis. Used only when the analyst supplies a local source path.
Never a replacement for dynamic testing; findings are correlated as supporting signals.
Requires `pip install semgrep` (or semgrep on PATH). No-ops cleanly if unavailable.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

# Minimal built-in ruleset mapping to our three categories (Semgrep registry rules can be
# used instead via --config=p/owasp-top-ten when online).
RULE_CONFIG = "p/owasp-top-ten"

CATEGORY_HINTS = {
    "xss": ["xss", "cross-site-scripting", "innerhtml", "dangerouslysetinnerhtml", "document-write"],
    "sqli": ["sql", "sqli", "sql-injection", "tainted-sql"],
    "idor": ["idor", "authorization", "access-control", "broken-access", "insecure-object"],
}


def available() -> bool:
    return shutil.which("semgrep") is not None


def status() -> dict[str, Any]:
    return {"available": available(), "config": RULE_CONFIG}


def _categorize(check_id: str, message: str) -> str | None:
    blob = f"{check_id} {message}".lower()
    for cat, hints in CATEGORY_HINTS.items():
        if any(h in blob for h in hints):
            return cat
    return None


def scan_path(source_path: str, category: str | None = None,
              timeout_s: int = 180) -> dict[str, Any]:
    if not available():
        return {"available": False, "findings": [], "note": "semgrep not installed"}
    path = Path(source_path)
    if not path.exists():
        return {"available": True, "findings": [], "error": f"path not found: {source_path}"}
    try:
        proc = subprocess.run(
            ["semgrep", "--config", RULE_CONFIG, "--json", "--quiet", "--timeout", "30", str(path)],
            capture_output=True, text=True, timeout=timeout_s)
        data = json.loads(proc.stdout or "{}")
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as e:
        return {"available": True, "findings": [], "error": str(e)}
    findings = []
    for r in data.get("results", []):
        cat = _categorize(r.get("check_id", ""), r.get("extra", {}).get("message", ""))
        if category and cat != category:
            continue
        findings.append({
            "check_id": r.get("check_id"),
            "category": cat,
            "severity": r.get("extra", {}).get("severity"),
            "message": (r.get("extra", {}).get("message") or "")[:300],
            "file": r.get("path"),
            "line": r.get("start", {}).get("line"),
            "source": "semgrep",
        })
    return {"available": True, "findings": findings}
