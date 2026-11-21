"""Offline unit tests (no network, no lab). Run: python -m pytest backend/tests/test_units.py"""
from __future__ import annotations

import pytest

from backend.core.scope_manager import (BudgetExceeded, ScopeGuard, ScopeViolation,
                                        host_matches, validate_target_definition)
from backend.core import correlation
from backend.core.skill_base import MEDIUM, NEGATIVE, STRONG, Observation
from backend.skills.sqli.skill import sql_errors
from backend.skills.xss.skill import classify_context, surviving_chars


# ---- scope manager ----
def test_host_matches():
    assert host_matches("127.0.0.1:8777", "127.0.0.1:8777")
    assert host_matches("a.example.com", "*.example.com")
    assert not host_matches("evil.com", "*.example.com")
    assert not host_matches("example.com:80", "example.com:443")


def test_scope_blocks_out_of_scope_and_methods():
    g = ScopeGuard(target_id="t", allowed_hosts=["example.com"], active_authorized=True)
    with pytest.raises(ScopeViolation):
        g.check("GET", "http://evil.com/")
    with pytest.raises(ScopeViolation):
        g.check("DELETE", "http://example.com/")          # forbidden method
    g.check("GET", "http://example.com/ok")               # allowed


def test_passive_blocks_active_without_authorization():
    g = ScopeGuard(target_id="t", allowed_hosts=["example.com"], active_authorized=False)
    with pytest.raises(ScopeViolation):
        g.check("POST", "http://example.com/x")
    with pytest.raises(ScopeViolation):
        g.check("GET", "http://example.com/x", active=True)
    g.check("GET", "http://example.com/x")                # passive GET fine


def test_budget_enforced():
    g = ScopeGuard(target_id="t", allowed_hosts=["example.com"], active_authorized=True, max_requests=1)
    g.requests_used = 1
    with pytest.raises(BudgetExceeded):
        g.check("GET", "http://example.com/x")


def test_validate_target_definition():
    assert validate_target_definition("http://a.com/", ["a.com"]) == []
    assert validate_target_definition("http://a.com/", ["*"])        # too broad -> problems
    assert validate_target_definition("ftp://a.com", ["a.com"])      # bad scheme


# ---- detection helpers ----
def test_sql_error_signatures():
    assert sql_errors("You have an error in your SQL syntax near")[0][0] == "MySQL/MariaDB"
    assert sql_errors("ORA-00933: SQL command not properly ended")[0][0] == "Oracle"
    assert sql_errors("just a normal page") == []


def test_xss_context_and_chars():
    body = '<html><body>Results for: <vhx>MARK</vhx> and attr="MARK"</body></html>'
    ctxs = {c["context"] for c in classify_context(body, "MARK")}
    assert "html_text" in ctxs or "attribute" in ctxs
    s = surviving_chars('<MARK and MARK"', "MARK")
    assert s["lt"] is True and s["dquote"] is True


# ---- correlation engine ----
def _obs(strength, kind="x"):
    return Observation(skill="sqli", kind=kind, endpoint="http://t/e", method="GET",
                       parameter="id", strength=strength, detail="d")


def test_strong_observation_confirms():
    f = correlation.correlate("sqli", [_obs(STRONG)], rag=[], ml_by_text={})[0]
    assert f.status == correlation.STATUS_CONFIRMED and f.confidence >= 0.8


def test_medium_is_potential_not_confirmed():
    f = correlation.correlate("sqli", [_obs(MEDIUM)], rag=[], ml_by_text={})[0]
    assert f.status == correlation.STATUS_POTENTIAL


def test_llm_cannot_upgrade_without_strong_evidence():
    llm = {"assessment": "confirmed", "confidence": 0.99, "reasoning": "looks bad"}
    f = correlation.correlate("sqli", [_obs(MEDIUM)], rag=[], ml_by_text={}, llm=llm)[0]
    assert f.status == correlation.STATUS_POTENTIAL
    assert any(e["kind"] == "guardrail" for e in f.evidence)


def test_only_negative_is_not_confirmed():
    out = correlation.correlate("sqli", [_obs(NEGATIVE)], rag=[], ml_by_text={})
    assert all(f.status != correlation.STATUS_CONFIRMED for f in out)
