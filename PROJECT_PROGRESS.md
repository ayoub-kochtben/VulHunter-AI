# VulnHunter AI — Project Progress

Legend: ✅ done · 🟡 partial/optional · ⬜ todo

## Phase 1 — Project Foundation ✅
- Environment inspected (Python 3.12, Node 22 / Angular 21, Ollama with `qwen2.5:3b` + `bge-m3`,
  RTX 3050 4 GB, no Docker per user request).
- Modular project structure, Python venv, config system (`backend/config.py`), SQLite layer
  (`backend/db.py`), `.gitignore`, `requirements.txt`, README, this file.

## Phase 2 — Data Collection ✅
- Robots-aware, attribution-preserving collector (`intelligence/collector/base.py`).
- Curated, clearly-labeled seed corpus (`datasets/raw/seed_reports.json`) for XSS/SQLi/IDOR.
- Dedup by content hash; real vs synthetic kept distinct (`is_synthetic`).

## Phase 3 — RAG ✅
- ChromaDB persistent store, one collection per category (`intelligence/rag/store.py`).
- Local MiniLM embeddings (CPU, keeps GPU free for the LLM); chunking + metadata.
- Ingestion script `scripts/ingest_intel.py`; retrieval quality verified.

## Phase 4 — Skills ✅
- Three independent skills (xss, sqli, idor), each with `SKILL.md`, `rules/rules.json`,
  `knowledge/`, `reports/sources.json`, shared HTTP engine, evidence levels & FP rules.
- Common skill contract (`core/skill_base.py`) + loader (`core/skill_loader.py`).

## Phase 5 — Investigation Engine ✅
- Scope Manager (`core/scope_manager.py`): host allowlist, path rules, method restrictions,
  rate limit, request budget, stop flag, audit log.
- HTTP analyzer (`scanner/http_analyzer.py`) + endpoint discovery (`scanner/endpoint_discovery.py`).
- Evidence correlation engine (`core/correlation.py`).
- OWASP ZAP integration 🟡 optional (`scanner/zap_integration.py`, disabled by default).

## Phase 6 — Machine Learning ✅
- TF-IDF + Logistic Regression observation classifier (`intelligence/ml/`).
- Honest held-out metrics (accuracy/precision/recall/F1/confusion matrix) saved to `models/`.
- Bootstrap data is clearly labeled synthetic; real observations can be appended & retrained.
- Optional: system runs fully without the model.

## Phase 7 — Local AI Agent ✅
- Orchestrator (`core/orchestrator.py`) coordinates discovery → skill → ZAP/Semgrep → RAG → ML →
  LLM → correlation → findings.
- Ollama client (`core/llm.py`) interprets evidence with strict guardrails; degrades gracefully.

## Phase 8 — Angular Dashboard ✅
- Standalone Angular 21 app: 9 pages (dashboard, new investigation, skills, HTTP analyzer, AI
  investigation with live polling, findings, intelligence, ML evaluation, reports) + API service +
  cyber dashboard theme. Builds clean; verified live in-browser against the running backend.

## Phase 9 — Testing & Validation ✅ (local)
- Local vulnerable lab (`scripts/testlab/vulnlab.py`) replaces Docker labs.
- E2E test (`backend/tests/test_e2e.py`): confirmed XSS, SQLi (boolean), IDOR; safe controls
  correctly NOT confirmed; PDF report generated. Unit tests (`test_units.py`) all pass.
- 🟡 Juice Shop / DVWA / PortSwigger labs: supported by scope config; run them yourself and point
  a target at them (notes in README). Not auto-run here (no Docker; PortSwigger per-lab auth).

## Phase 10 — Documentation ✅
- README with install/config/architecture/limitations ✅; screenshots ✅ (docs/screenshots/).

## Semgrep 🟡 optional
- `scanner/semgrep_integration.py`; used only when a source path is supplied and semgrep installed.

## v2 — Additional techniques per skill (recall boost)
- **XSS**: + Stored XSS (inert marker submitted via POST forms, render pages re-fetched for persistence).
- **SQLi**: + Authentication bypass (SQL tautology **and** NoSQL `{"$ne":null}` operator injection on
  login endpoints) + UNION column-count fingerprint (detection only, no data extraction).
- **IDOR**: + Bounded object-reference enumeration (tiny declared id neighbourhood, attacker view).
- Validated on Juice Shop: **SQL auth-bypass on `/rest/user/login` confirmed** (previously missed).
  ML dataset extended for the new observation kinds; units + e2e still green.

## v3 — Automatic DOM-XSS confirmation (Playwright)
- New `scanner/browser_verifier.py`: replays context-aware payloads in headless Chromium and proves
  script execution via captured dialog/console/`window.name` channels (token-based oracle; dialogs
  captured programmatically, nothing blocks). Optional — system runs without it.
- Wired into the XSS skill: declared `dom_urls` (SPA routes with `{xss}`) and GET injection points
  are auto-verified; a proven execution upgrades the finding to confirmed `xss_executed_browser`.
- **Juice Shop DOM-XSS (`/#/search?q=`) is now auto-confirmed (confidence 1.0)** — previously only
  "potential". Shown in the dashboard engine status; units + e2e still green.

## v4 — ML module removed
The ML classifier (and its evaluation page) was removed at the user's request: it added little
value (trained on synthetic bootstrap data, only a prioritization hint). Findings now rest on HTTP
evidence, RAG context, the local LLM and the browser verifier. Correlation, API and UI updated;
units + e2e green.
