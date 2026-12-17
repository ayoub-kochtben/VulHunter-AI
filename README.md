# VulnHunter AI

An AI-assisted **web vulnerability investigation agent** for **authorized** testing. A user picks a
target, defines an explicit scope, and manually selects one skill — **XSS**, **SQL Injection** or
**IDOR**. The agent coordinates an HTTP engine, specialized detection skills, a RAG knowledge base
of public reports, an ML classifier and a local LLM, then produces an **evidence-based** report.

> ⚠️ **Authorized use only.** Only test systems you own or are explicitly permitted to test
> (local labs, your own apps, or a bug-bounty target strictly within its published scope). The
> Scope Manager enforces an allowlist, rate limits, a request budget and a stop button, and blocks
> destructive methods. Active testing is off until you explicitly authorize it per target.

## Why it is not just a chatbot
Every conclusion is tied to technical evidence collected from the target. The LLM only *interprets*
evidence; it cannot mark something "confirmed" without a strong, reproducible observation. RAG
similarity and ML predictions are **supporting context, never proof**.

## Demo video



https://github.com/user-attachments/assets/12101ae0-d01b-4c27-9ecc-0a2f58edb52a


## Screenshots
![Dashboard](docs/screenshots/dashboard.jpg)
![AI Investigation](docs/screenshots/ai-investigation.jpg)

## Demonstration — OWASP Juice Shop (real target)
All three skills were run against a locally installed OWASP Juice Shop (v20.4.0, Node, no Docker),
which is a deliberately vulnerable application intended for authorized security practice.

| Skill | Result | Evidence |
|-------|--------|----------|
| **SQLi** | 🔴 **Confirmed** (1.0) | DB error triggered by syntax-breaking input on `/rest/products/search?q=` |
| **IDOR** | 🔴 **Confirmed** (1.0) | attacker account read the owner's basket `/rest/basket/6`; owner-only marker `"UserId":26` present |
| **XSS**  | 🟠 **Potential** → manually confirmed | tool reported DOM source→sink indicators + missing CSP (honest: not provable from a JSON server response), then confirmed in-browser |

### Why XSS is reported "potential", not auto-"confirmed"
Juice Shop's XSS is **DOM-based** (Angular `bypassSecurityTrustHtml` on the search field) and the REST
API returns JSON, so no HTML injection is provable from the *server response*. The engine therefore
flags it as weak/potential requiring manual verification — rather than fabricating a confirmation.
This is the intended "evidence-based → manual verification" workflow.

### Manual DOM-XSS confirmation (browser)
Injecting `<img src=x onerror="…">` via `#/search?q=` executed JavaScript in Juice Shop's origin
(console marker logged, `document.title` rewritten to `VH_XSS_PROVEN`, the `<img>` rendered into the
DOM). A non-`alert()` payload was used on purpose so no blocking dialog is triggered. Juice Shop's own
challenge banners ("View another user's shopping basket", error handling) independently corroborate
the IDOR and SQLi findings.

![Juice Shop DOM XSS confirmed](docs/screenshots/juiceshop-dom-xss.jpg)

### Reproduce
```bash
# 1. install & run Juice Shop (prebuilt node build, no Docker)
#    download juice-shop-<ver>_node22_win32_x64.zip from the project's GitHub releases,
#    unzip into labs/juice-shop, then:
cd labs/juice-shop && node build/app.js        # http://127.0.0.1:3000
# 2. in the VulnHunter dashboard: create a target scoped to 127.0.0.1:3000, authorize active
#    testing, (for IDOR) add two test accounts' bearer tokens, then launch each skill.
```

## Architecture
```
Main Agent (orchestrator)
  ├─ Scope Manager        host allowlist, rate/budget limits, audit log, stop
  ├─ HTTP Analyzer        scope-checked requests, evidence capture, discovery
  ├─ Skills (xss|sqli|idor)   independent detectors, shared HTTP engine
  ├─ RAG (ChromaDB)       per-category public-report retrieval

  ├─ LLM (Ollama)         evidence interpretation with guardrails
  ├─ ZAP / Semgrep        optional scanner & source-code signals
  └─ Correlation Engine   fuses signals -> findings (confirmed/potential/FP/not-detected)
```

## Requirements
- Python 3.12, Node 22 + Angular CLI 21
- [Ollama](https://ollama.com) with a small model: `ollama pull qwen2.5:3b` (fits 4 GB VRAM) and
  `ollama pull bge-m3` (optional, only if you switch embeddings to Ollama).
- Optional: OWASP ZAP (daemon mode), Semgrep (`pip install semgrep`).

## Setup
```bash
# backend
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python -m scripts.ingest_intel          # build intel DB + RAG
.venv\Scripts\python -m backend.intelligence.ml.classifier  # (optional) pre-train ML
uvicorn backend.main:app --reload                     # API on http://127.0.0.1:8000

# frontend
cd frontend-angular
npm install
npm start                                             # UI on http://127.0.0.1:4200
```
Open the dashboard, create a target with its scope, pick a skill, and launch an investigation.

## Configuration
All settings live in `backend/config.py` and can be overridden with `VH_`-prefixed env vars or a
`.env` file, e.g.:
```
VH_LLM__MODEL=qwen2.5:7b          # if you have more VRAM
VH_EMBEDDING__PROVIDER=ollama     # use bge-m3 embeddings instead of MiniLM
VH_ZAP__ENABLED=true
VH_ZAP__API_KEY=...​
```
LLM, embedding, RAG and ML are configured independently so models can be swapped. Only one large
model is loaded on the GPU at a time (embeddings run on CPU; `keep_alive` frees the LLM quickly).

## Testing environments (no Docker)
- **Built-in local lab:** `python -m scripts.testlab.vulnlab 8777` — intentionally vulnerable
  endpoints plus safe controls, bound to `127.0.0.1`. Used by the automated tests.
- **OWASP Juice Shop / DVWA:** run them locally (e.g. Juice Shop via `npm start`, DVWA via PHP),
  then create a target scoped to `127.0.0.1:<port>` and authorize active testing.
- **PortSwigger Web Security Academy:** only point a target at an individual lab you are solving,
  within its permitted workflow. Do not scan PortSwigger's general infrastructure.

### Run the tests
```bash
.venv\Scripts\python -m pytest backend/tests/test_units.py -q      # offline unit tests
python -m scripts.testlab.vulnlab 8777 &                           # start lab
.venv\Scripts\python -m backend.tests.test_e2e                     # end-to-end detection
```

## API (selected)
`POST /api/targets`, `PATCH /api/targets/{id}/scope`, `POST /api/scope/check`,
`GET /api/skills`, `POST /api/investigations`, `GET /api/investigations/{id}/status`,
`POST /api/investigations/{id}/stop`, `GET /api/investigations/{id}/findings`,
`POST /api/http/probe`, `POST /api/rag/search`, `GET/POST /api/ml/*`,
`GET /api/reports/{id}` (+ `/pdf`), `GET /api/status`. Full docs at `/docs`.

## Datasets & model honesty
- RAG corpus: curated, **attributed** public-knowledge summaries + OWASP/PortSwigger reference
  links (`datasets/raw/seed_reports.json`, skill `knowledge/` and `reports/sources.json`).
- ML bootstrap data (`datasets/ml/observations.jsonl`) is **clearly labeled synthetic**; reported
  metrics come from an honest held-out split and measure separability of those templated examples,
  **not** field accuracy. Append real labeled observations and retrain for meaningful numbers.

## Limitations
- The LLM is small (3B) for a 4 GB GPU; it summarizes evidence, it does not discover vulns.
- Detection focuses on three categories and favors precision (few false positives) over recall.
- Time-based SQLi is load-sensitive and capped at "potential".
- Stored-XSS and IDOR need the operator to supply controlled accounts/resources.

## Safety summary
Allowlist scope · passive by default · explicit active authorization · rate limit + request budget
· request timeouts · audit log (`data/audit.log`) · stop button · no destructive methods · no data
modification · IDOR only across the operator's own test accounts.

## License / attribution
Public references retain their original source, URL and license. Respect robots.txt, site terms and
program rules when collecting new reports.

### Automatic DOM-XSS confirmation (v3)
With Playwright installed, the XSS skill now auto-confirms DOM-based XSS: pass the SPA route as a
`dom_urls` template (e.g. `http://127.0.0.1:3000/#/search?q={xss}`) and the engine replays payloads
in headless Chromium, proving execution via a token-based dialog/console oracle. On Juice Shop this
turns the previous "potential" DOM-XSS into a **confirmed** finding automatically — the manual
browser step above is no longer required.
