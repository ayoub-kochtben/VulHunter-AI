"""Optional OWASP ZAP integration via its REST API. Disabled by default.

Enable by running ZAP in daemon mode and setting VH_ZAP__ENABLED=true,
VH_ZAP__API_KEY=... , VH_ZAP__BASE_URL=http://127.0.0.1:8090.
Scope is still enforced by the caller: ZAP is only pointed at authorized targets.
"""
from __future__ import annotations

import time
from typing import Any

import httpx

from backend.config import settings


def available() -> bool:
    if not settings.zap.enabled:
        return False
    try:
        with httpx.Client(base_url=settings.zap.base_url, timeout=3) as c:
            return c.get("/JSON/core/view/version/",
                         params={"apikey": settings.zap.api_key}).status_code == 200
    except httpx.HTTPError:
        return False


def status() -> dict[str, Any]:
    info = {"enabled": settings.zap.enabled, "base_url": settings.zap.base_url, "available": False}
    if settings.zap.enabled:
        info["available"] = available()
    return info


def _get(client, path, **params):
    params["apikey"] = settings.zap.api_key
    r = client.get(path, params=params)
    r.raise_for_status()
    return r.json()


def passive_scan(target_url: str, max_wait_s: int = 60) -> dict[str, Any]:
    """Spider + passive scan only (no active attack). Returns normalized alerts."""
    if not available():
        return {"available": False, "alerts": [], "note": "ZAP not available/enabled"}
    try:
        with httpx.Client(base_url=settings.zap.base_url, timeout=30) as c:
            scan_id = _get(c, "/JSON/spider/action/scan/", url=target_url,
                           maxChildren=10, recurse="true").get("scan")
            deadline = time.time() + max_wait_s
            while time.time() < deadline:
                if int(_get(c, "/JSON/spider/view/status/", scanId=scan_id).get("status", 0)) >= 100:
                    break
                time.sleep(2)
            time.sleep(3)  # let the passive scanner drain
            alerts = _get(c, "/JSON/core/view/alerts/", baseurl=target_url).get("alerts", [])
            return {"available": True, "alerts": [_normalize(a) for a in alerts]}
    except httpx.HTTPError as e:
        return {"available": True, "alerts": [], "error": str(e)}


CATEGORY_MAP = {"cross site scripting": "xss", "xss": "xss", "sql injection": "sqli",
                "sqli": "sqli", "insecure direct object": "idor",
                "access control": "idor", "authorization": "idor"}


def _normalize(a: dict) -> dict[str, Any]:
    name = (a.get("alert") or a.get("name") or "").lower()
    category = next((v for k, v in CATEGORY_MAP.items() if k in name), None)
    return {"name": a.get("alert") or a.get("name"), "risk": a.get("risk"),
            "confidence": a.get("confidence"), "url": a.get("url"), "param": a.get("param"),
            "evidence": (a.get("evidence") or "")[:300], "category": category,
            "cweid": a.get("cweid"), "source": "owasp-zap"}
