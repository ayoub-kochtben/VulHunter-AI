"""SQLite persistence (stdlib sqlite3, JSON columns). Thread-safe via short-lived connections."""
from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from backend.config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, base_url TEXT NOT NULL,
    allowed_hosts TEXT NOT NULL, allowed_path_prefixes TEXT NOT NULL,
    excluded_paths TEXT NOT NULL, environment TEXT NOT NULL,
    authorization_note TEXT NOT NULL, active_testing_authorized INTEGER NOT NULL,
    rate_limit_rps REAL NOT NULL, max_requests INTEGER NOT NULL,
    test_accounts TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY, target_id TEXT NOT NULL, skill TEXT NOT NULL,
    mode TEXT NOT NULL, status TEXT NOT NULL, progress INTEGER NOT NULL DEFAULT 0,
    steps TEXT NOT NULL DEFAULT '[]', options TEXT NOT NULL DEFAULT '{}',
    rag_results TEXT NOT NULL DEFAULT '[]', ml_predictions TEXT NOT NULL DEFAULT '[]',
    scanner_results TEXT NOT NULL DEFAULT '{}', llm_analysis TEXT,
    summary TEXT, requests_used INTEGER NOT NULL DEFAULT 0, error TEXT,
    created_at TEXT NOT NULL, finished_at TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL, category TEXT NOT NULL,
    title TEXT NOT NULL, endpoint TEXT NOT NULL, parameter TEXT,
    status TEXT NOT NULL, severity TEXT NOT NULL, confidence REAL NOT NULL,
    evidence TEXT NOT NULL, related_reports TEXT NOT NULL, ml_prediction TEXT,
    sources TEXT NOT NULL, risk TEXT NOT NULL, remediation TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS http_exchanges (
    id TEXT PRIMARY KEY, investigation_id TEXT, method TEXT NOT NULL, url TEXT NOT NULL,
    request_headers TEXT NOT NULL, request_body TEXT, status INTEGER,
    response_headers TEXT, response_body TEXT, elapsed_ms REAL, redirects TEXT,
    error TEXT, note TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS intel_documents (
    id TEXT PRIMARY KEY, content_hash TEXT UNIQUE NOT NULL, title TEXT NOT NULL,
    url TEXT NOT NULL, source TEXT NOT NULL, published TEXT, category TEXT NOT NULL,
    description TEXT, root_cause TEXT, detection TEXT, impact TEXT, remediation TEXT,
    indicators TEXT NOT NULL DEFAULT '[]', license TEXT, is_synthetic INTEGER NOT NULL DEFAULT 0,
    collected_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_findings_inv ON findings(investigation_id);
CREATE INDEX IF NOT EXISTS ix_http_inv ON http_exchanges(investigation_id);
CREATE INDEX IF NOT EXISTS ix_intel_cat ON intel_documents(category);
"""

JSON_COLUMNS = {
    "allowed_hosts", "allowed_path_prefixes", "excluded_paths", "test_accounts", "steps",
    "options", "rag_results", "ml_predictions", "scanner_results", "evidence",
    "related_reports", "ml_prediction", "sources", "request_headers", "response_headers",
    "redirects", "indicators", "llm_analysis", "summary",
}
BOOL_COLUMNS = {"active_testing_authorized", "is_synthetic"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id() -> str:
    return uuid.uuid4().hex[:16]


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(settings.db_path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with connect() as c:
        c.executescript(SCHEMA)


def _encode(row: dict[str, Any]) -> dict[str, Any]:
    out = {}
    for k, v in row.items():
        if k in JSON_COLUMNS and v is not None:
            out[k] = json.dumps(v, default=str)
        elif k in BOOL_COLUMNS:
            out[k] = int(bool(v))
        else:
            out[k] = v
    return out


def _decode(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    d = dict(row)
    for k in d:
        if k in JSON_COLUMNS and isinstance(d[k], str):
            try:
                d[k] = json.loads(d[k])
            except json.JSONDecodeError:
                pass
        elif k in BOOL_COLUMNS and d[k] is not None:
            d[k] = bool(d[k])
    return d


def insert(table: str, row: dict[str, Any], or_ignore: bool = False) -> bool:
    row = _encode(row)
    cols = ",".join(row)
    qs = ",".join("?" for _ in row)
    verb = "INSERT OR IGNORE" if or_ignore else "INSERT"
    with connect() as c:
        cur = c.execute(f"{verb} INTO {table} ({cols}) VALUES ({qs})", tuple(row.values()))
        return cur.rowcount > 0


def update(table: str, id_: str, fields: dict[str, Any]) -> None:
    if not fields:
        return
    fields = _encode(fields)
    sets = ",".join(f"{k}=?" for k in fields)
    with connect() as c:
        c.execute(f"UPDATE {table} SET {sets} WHERE id=?", (*fields.values(), id_))


def get(table: str, id_: str) -> dict[str, Any] | None:
    with connect() as c:
        return _decode(c.execute(f"SELECT * FROM {table} WHERE id=?", (id_,)).fetchone())


def query(sql: str, params: tuple = ()) -> list[dict[str, Any]]:
    with connect() as c:
        return [_decode(r) for r in c.execute(sql, params).fetchall()]


def execute(sql: str, params: tuple = ()) -> int:
    with connect() as c:
        return c.execute(sql, params).rowcount
