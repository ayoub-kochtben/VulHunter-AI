"""VulnHunter AI — FastAPI entrypoint.  Run: uvicorn backend.main:app --reload"""
from __future__ import annotations

import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api.routes import router
from backend.config import settings
from backend.db import init_db

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("vulnhunter")

app = FastAPI(title="VulnHunter AI", version="1.0",
              description="AI-assisted web vulnerability investigation agent (XSS / SQLi / IDOR). "
                          "Authorized testing only.")
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_methods=["*"],
                   allow_headers=["*"])
app.include_router(router)


@app.on_event("startup")
def _startup():
    init_db()
    log.info("VulnHunter AI started. DB=%s", settings.db_path)


@app.get("/")
def root():
    return {"name": "VulnHunter AI", "status": "ok", "docs": "/docs", "api": "/api/status"}


@app.get("/health")
def health():
    return {"status": "healthy"}
