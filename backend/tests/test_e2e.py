"""End-to-end test against the local VulnLab. Requires the lab running on 127.0.0.1:8777.
Start it with:  python -m scripts.testlab.vulnlab 8777
Run:  python -m backend.tests.test_e2e
"""
from __future__ import annotations

import time

from fastapi.testclient import TestClient

from backend.main import app

LAB = "http://127.0.0.1:8777"
c = TestClient(app)


def _wait(iid, timeout=120):
    for _ in range(timeout * 2):
        s = c.get(f"/api/investigations/{iid}/status").json()
        if s["status"] in ("completed", "stopped", "error"):
            return s
        time.sleep(0.5)
    raise TimeoutError("investigation did not finish")


def run():
    # 1. Create an authorized target scoped to the lab, with two IDOR test accounts.
    t = c.post("/api/targets", json={
        "name": "Local VulnLab", "base_url": f"{LAB}/", "allowed_hosts": ["127.0.0.1:8777"],
        "environment": "local", "active_testing_authorized": True,
        "authorization_note": "Self-owned local test lab.", "rate_limit_rps": 25, "max_requests": 300,
        "test_accounts": [
            {"label": "alice", "role": "owner", "cookies": {"session": "alice-token"}},
            {"label": "bob", "role": "attacker", "cookies": {"session": "bob-token"}},
        ]}).json()
    tid = t["id"]
    print("target:", tid, t["base_url"])

    # Scope guard sanity
    assert c.post("/api/scope/check", json={"target_id": tid, "url": "http://evil.com/x"}).json()["in_scope"] is False
    assert c.post("/api/scope/check", json={"target_id": tid, "url": f"{LAB}/item?id=1"}).json()["in_scope"] is True

    results = {}
    for skill, options in [
        ("xss", {"seed_urls": [f"{LAB}/search?q=hello", f"{LAB}/safe?q=hi"], "allow_form_posts": True}),
        ("sqli", {"seed_urls": [f"{LAB}/item?id=1"], "time_based": False}),
        ("idor", {"resources": [
            {"url": f"{LAB}/orders/1001", "contains": "secret_alice_order_1001"},
            {"url": f"{LAB}/myorders/1001", "contains": "secret_alice_order_1001"}]}),
    ]:
        r = c.post("/api/investigations", json={"target_id": tid, "skill": skill,
                                                "mode": "active", "options": options}).json()
        iid = r["id"]
        st = _wait(iid)
        findings = c.get(f"/api/investigations/{iid}/findings").json()
        inv = c.get(f"/api/investigations/{iid}").json()
        results[skill] = (iid, st["status"], findings, inv)
        print(f"\n=== {skill.upper()} [{st['status']}] requests={inv.get('requests_used')} ===")
        print("LLM:", (inv.get("llm_analysis") or {}).get("assessment"))
        for f in findings:
            print(f"  [{f['status']}/{f['confidence']}] {f['title']} @ {f['endpoint']} "
                  f"param={f['parameter']} sources={f['sources']}")

    # Assertions: true positives detected, safe endpoint not a confirmed XSS
    xss_f = results["xss"][2]
    assert any(f["category"] == "xss" and f["status"] == "confirmed" and "search" in f["endpoint"]
               for f in xss_f), "expected confirmed reflected XSS on /search"
    assert not any(f["status"] == "confirmed" and "/safe" in f["endpoint"] for f in xss_f), \
        "/safe must NOT be a confirmed XSS (false-positive control)"

    sqli_f = results["sqli"][2]
    assert any(f["category"] == "sqli" and f["status"] in ("confirmed", "potential")
               and "item" in f["endpoint"] for f in sqli_f), "expected SQLi on /item"

    idor_f = results["idor"][2]
    assert any(f["category"] == "idor" and f["status"] == "confirmed" and "/orders/" in f["endpoint"]
               for f in idor_f), "expected confirmed IDOR on /orders/1001"
    assert not any(f["status"] == "confirmed" and "/myorders/" in f["endpoint"] for f in idor_f), \
        "/myorders must NOT be a confirmed IDOR (authz enforced control)"

    # Report + PDF
    rep = c.get(f"/api/reports/{results['idor'][0]}").json()
    assert rep["findings"], "report should contain findings"
    pdf = c.get(f"/api/reports/{results['idor'][0]}/pdf")
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    print("\nPDF report OK:", len(pdf.content), "bytes")
    print("\nALL E2E ASSERTIONS PASSED")


if __name__ == "__main__":
    run()
