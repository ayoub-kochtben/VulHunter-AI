"""All API endpoints."""
from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, HTTPException
from fastapi.responses import FileResponse

from backend import db
from backend.api import schemas
from backend.config import settings
from backend.core import llm, orchestrator
from backend.core.scope_manager import ScopeGuard, validate_target_definition, normalize_host
from backend.core.skill_loader import list_skills, load_meta
from backend.intelligence.collector.base import all_docs, counts
from backend.intelligence.ml import classifier, dataset
from backend.intelligence.rag import embeddings
from backend.intelligence.rag import store as rag_store
from backend.reports import generator
from backend.scanner import browser_verifier, semgrep_integration, zap_integration
from backend.scanner.http_analyzer import HttpAnalyzer, extract_forms, header_observations, query_params

router = APIRouter(prefix="/api")


# ---------------- Targets & scope ----------------
@router.post("/targets")
def create_target(body: schemas.TargetCreate):
    hosts = body.allowed_hosts or [normalize_host(body.base_url)]
    problems = validate_target_definition(body.base_url, hosts)
    if problems:
        raise HTTPException(400, {"errors": problems})
    tid = db.new_id()
    db.insert("targets", {
        "id": tid, "name": body.name, "base_url": body.base_url, "allowed_hosts": hosts,
        "allowed_path_prefixes": body.allowed_path_prefixes, "excluded_paths": body.excluded_paths,
        "environment": body.environment, "authorization_note": body.authorization_note,
        "active_testing_authorized": body.active_testing_authorized,
        "rate_limit_rps": body.rate_limit_rps, "max_requests": body.max_requests,
        "test_accounts": [a.model_dump() for a in body.test_accounts], "created_at": db.now_iso()})
    return db.get("targets", tid)


@router.get("/targets")
def list_targets():
    return db.query("SELECT * FROM targets ORDER BY created_at DESC")


@router.get("/targets/{tid}")
def get_target(tid: str):
    t = db.get("targets", tid)
    if not t:
        raise HTTPException(404, "target not found")
    return t


@router.patch("/targets/{tid}/scope")
def update_scope(tid: str, body: schemas.ScopeUpdate):
    t = db.get("targets", tid)
    if not t:
        raise HTTPException(404, "target not found")
    fields = {k: v for k, v in body.model_dump().items() if v is not None}
    if "allowed_hosts" in fields:
        problems = validate_target_definition(t["base_url"], fields["allowed_hosts"])
        if problems:
            raise HTTPException(400, {"errors": problems})
    db.update("targets", tid, fields)
    return db.get("targets", tid)


@router.post("/scope/check")
def scope_check(body: schemas.ScopeCheck):
    t = db.get("targets", body.target_id)
    if not t:
        raise HTTPException(404, "target not found")
    guard = ScopeGuard.from_target(t)
    in_scope, reason = guard.in_scope(body.url)
    return {"in_scope": in_scope, "reason": reason,
            "active_authorized": bool(t["active_testing_authorized"])}


# ---------------- Skills ----------------
@router.get("/skills")
def get_skills():
    return list_skills()


@router.get("/skills/{name}")
def skill_detail(name: str):
    try:
        m = load_meta(name)
    except Exception:
        raise HTTPException(404, "skill not found")
    return {"name": m["name"], "title": m["title"], "description": m["description"],
            "skill_md": m["skill_md"], "rules": m["rules"], "knowledge": m["knowledge"],
            "public_reports": m["public_reports"], "test_cases": m["test_cases"]}


# ---------------- Investigations ----------------
@router.post("/investigations")
async def start_investigation(body: schemas.InvestigationCreate, bg: BackgroundTasks):
    t = db.get("targets", body.target_id)
    if not t:
        raise HTTPException(404, "target not found")
    if body.mode == "active" and not t["active_testing_authorized"]:
        raise HTTPException(400, "active testing not authorized for this target; enable it in scope")
    iid = db.new_id()
    db.insert("investigations", {
        "id": iid, "target_id": body.target_id, "skill": body.skill, "mode": body.mode,
        "status": "queued", "progress": 0, "steps": [], "options": body.options,
        "created_at": db.now_iso()})
    bg.add_task(_run_bg, iid)
    return {"id": iid, "status": "queued"}


def _run_bg(investigation_id: str):
    asyncio.run(orchestrator.launch(investigation_id))


@router.get("/investigations")
def list_investigations(limit: int = 50):
    return db.query("SELECT id,target_id,skill,mode,status,progress,summary,created_at,finished_at "
                    "FROM investigations ORDER BY created_at DESC LIMIT ?", (limit,))


@router.get("/investigations/{iid}")
def get_investigation(iid: str):
    inv = db.get("investigations", iid)
    if not inv:
        raise HTTPException(404, "investigation not found")
    inv["running"] = orchestrator.is_running(iid)
    return inv


@router.get("/investigations/{iid}/status")
def investigation_status(iid: str):
    inv = db.get("investigations", iid)
    if not inv:
        raise HTTPException(404, "investigation not found")
    return {"id": iid, "status": inv["status"], "progress": inv["progress"],
            "steps": inv["steps"], "running": orchestrator.is_running(iid)}


@router.post("/investigations/{iid}/stop")
def stop_investigation(iid: str):
    ok = orchestrator.stop_investigation(iid)
    if not ok:
        raise HTTPException(409, "investigation is not running")
    return {"stopped": True}


@router.get("/investigations/{iid}/findings")
def investigation_findings(iid: str):
    return db.query("SELECT * FROM findings WHERE investigation_id=? ORDER BY confidence DESC", (iid,))


@router.get("/investigations/{iid}/exchanges")
def investigation_exchanges(iid: str, limit: int = 200):
    return db.query("SELECT * FROM http_exchanges WHERE investigation_id=? ORDER BY created_at LIMIT ?",
                    (iid, limit))


# ---------------- Findings (global) ----------------
@router.get("/findings")
def all_findings(status: str | None = None, category: str | None = None, limit: int = 200):
    sql = "SELECT * FROM findings"
    where, params = [], []
    if status:
        where.append("status=?"); params.append(status)
    if category:
        where.append("category=?"); params.append(category)
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    return db.query(sql, tuple(params))


# ---------------- Reports ----------------
@router.get("/reports/{iid}")
def report_json(iid: str):
    rep = generator.build_report(iid)
    if not rep:
        raise HTTPException(404, "investigation not found")
    return rep


@router.get("/reports/{iid}/pdf")
def report_pdf(iid: str):
    out = settings.evidence_dir / f"report_{iid}.pdf"
    path = generator.to_pdf(iid, str(out))
    if not path:
        raise HTTPException(404, "investigation not found")
    return FileResponse(path, media_type="application/pdf", filename=f"vulnhunter_{iid}.pdf")


# ---------------- HTTP Analyzer (manual probe) ----------------
@router.post("/http/probe")
async def http_probe(body: schemas.HttpProbe):
    t = db.get("targets", body.target_id)
    if not t:
        raise HTTPException(404, "target not found")
    guard = ScopeGuard.from_target(t)
    http = HttpAnalyzer(guard)
    try:
        ex = await http.request(body.method, body.url, params=body.params or None,
                                data=body.data, active=body.active, note="manual-probe")
    except Exception as e:
        raise HTTPException(400, str(e))
    finally:
        await http.close()
    out = ex.summary()
    out["query_params"] = query_params(ex.url)
    out["header_observations"] = header_observations(ex)
    if "html" in ex.content_type:
        out["forms"] = [f.__dict__ for f in extract_forms(ex.body, ex.url)]
    return out


# ---------------- RAG ----------------
@router.post("/rag/search")
def rag_search(body: schemas.RagQuery):
    return {"results": rag_store.search(body.category, body.query, top_k=body.top_k)}


@router.get("/rag/stats")
def rag_stats():
    return rag_store.stats()


# ---------------- Intelligence ----------------
@router.get("/intel")
def intel(category: str | None = None):
    docs = all_docs(category)
    for d in docs:
        d.pop("content_hash", None)
    return {"counts": counts(), "documents": docs}


# ---------------- ML ----------------
@router.get("/ml/status")
def ml_status():
    return classifier.status()


@router.get("/ml/metrics")
def ml_metrics():
    m = classifier.load_metrics()
    if not m:
        raise HTTPException(404, "model not trained yet; POST /api/ml/train")
    return m


@router.post("/ml/predict")
def ml_predict(body: schemas.MlPredict):
    p = classifier.predict(body.text)
    if p is None:
        raise HTTPException(503, "ML model unavailable")
    return p


@router.post("/ml/train")
def ml_train():
    dataset.write_dataset()
    return classifier.train()


# ---------------- System status ----------------
@router.get("/status")
def system_status():
    invs = db.query("SELECT status, COUNT(*) n FROM investigations GROUP BY status")
    fins = db.query("SELECT category, status, COUNT(*) n FROM findings GROUP BY category, status")
    return {
        "llm": llm.status(),
        "embeddings": embeddings.embedding_info(),
        "ml": classifier.status(),
        "rag": rag_store.stats(),
        "zap": zap_integration.status(),
        "semgrep": semgrep_integration.status(),
        "browser_verifier": browser_verifier.status(),
        "intel_counts": counts(),
        "investigations_by_status": {r["status"]: r["n"] for r in invs},
        "findings_distribution": fins,
        "targets": db.query("SELECT COUNT(*) n FROM targets")[0]["n"],
    }
