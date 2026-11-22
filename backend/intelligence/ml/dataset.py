"""Labeled dataset for the observation classifier.

Honesty rules (per project spec):
- These examples are CLEARLY SYNTHETIC: templated strings that resemble the textual
  observations the HTTP engine and skills produce. They are labeled as synthetic in the file.
- They are for bootstrapping only. Real observations captured during investigations can be
  appended (via add_labeled_observation) to retrain on genuine data later.
- We do NOT fabricate performance numbers; metrics come from an honest held-out split.

Classes: xss, sqli, idor, normal, unknown
"""
from __future__ import annotations

import json
import random
from pathlib import Path

from backend.config import settings

CLASSES = ["xss", "sqli", "idor", "normal", "unknown"]

_XSS = [
    "reflected_html_injection GET /search param=q: injected element <vh1x> parsed as real HTML, angle brackets unencoded",
    "reflected_context_breakout GET /page param=name: value reflected in attribute, double quote not encoded",
    "dom_source_sink GET /app.js: script reads location.hash and writes to innerHTML",
    "stored_html_injection POST /comment param=body: inert element parsed as HTML node on render",
    "existing_param_reflected GET /profile param=bio: value appears unencoded in html text context",
    "reflection marker returned verbatim inside script block with unescaped quote",
    "event handler attribute onmouseover reflects user input without encoding",
]
_SQLI = [
    "sql_error GET /item param=id: database error 'You have an error in your SQL syntax' after a syntax-breaking character",
    "boolean_differential GET /filter param=cat: true condition returns baseline page, false condition differs reproducibly",
    "time_delay GET /item param=id: response delayed to expected seconds reproducibly vs fast baseline",
    "sql_error_passive GET /list: page exposes ORA-00933 oracle database error",
    "syntax_server_error GET /item param=id: quote changes status 200 to 500 with no sql text",
    "postgresql syntax error at or near returned after appending a single quote to the parameter",
    "mysql unclosed quotation mark error disappears when quote is balanced",
    "auth_bypass_sql POST /rest/user/login param=email: SQL tautology yields authenticated token response",
    "auth_bypass_nosql POST /login param=email: NoSQL operator object returns authentication token for first user",
    "union_column_count GET /item param=id: ORDER BY accepted up to 3 then errors, query exposes 3 columns",
    "login bypass: wrong credentials rejected but OR 1=1 identifier returns a session token",
]
_IDOR = [
    "authz_bypass GET /orders/1001: attacker account received owner object, body similarity 0.98, status 200",
    "object_reference_param GET /invoice param=id: parameter looks like a direct object reference",
    "authz_bypass GET /api/users/{uuid}: unauthenticated client retrieved owner-private record with declared marker present",
    "horizontal access another user's document returned by changing numeric id",
    "bola api endpoint returns object for non-owner session with success status",
    "account parameter lets a second test user read the first user's private resource",
    "idor_enumeration GET /rest/basket/6: adjacent object ids return object-shaped responses to non-owner",
    "enumerable object reference: ids near the owned id are accessible as the attacker account",
]
_NORMAL = [
    "request GET /index.html status 200 standard html page no reflection no error",
    "reflection_encoded GET /search param=q: value reflected but angle brackets html-encoded",
    "authz_enforced GET /orders/1001: attacker client denied status 403 access control enforced",
    "unstable_baseline GET /feed param=x: baseline response dynamic comparison skipped",
    "request GET /static/app.css status 200 stylesheet",
    "login page returned to unauthenticated client status 302 redirect to /login",
    "value reflected in application/json response with special characters escaped",
]
_UNKNOWN = [
    "syntax_server_error GET /x param=p: status changed to 500 cause unclear insufficient evidence",
    "authz_inconclusive GET /doc/9: non-owner got status 200 but body similarity 0.4 ambiguous",
    "reflection_non_html GET /api param=q: value reflected in text/plain content type",
    "partial anomaly observed but not reproducible across repeats",
    "parameter triggers different length response but no error and no stable differential",
]

_POOL = {"xss": _XSS, "sqli": _SQLI, "idor": _IDOR, "normal": _NORMAL, "unknown": _UNKNOWN}
_PATHS = ["/search", "/item", "/page", "/profile", "/orders/42", "/api/v1/users/7",
          "/filter", "/doc/9", "/invoice", "/comment", "/account"]
_PARAMS = ["id", "q", "name", "cat", "user", "doc", "ref", "order", "file", "bio"]


def _augment(base: str, rng: random.Random) -> str:
    s = base
    if rng.random() < 0.5:
        s = s.replace("GET", rng.choice(["GET", "POST"]))
    for tok, pool in (("/search", _PATHS), ("param=q", None)):
        pass
    if rng.random() < 0.6:
        s += f" path={rng.choice(_PATHS)}"
    if rng.random() < 0.4:
        s += f" param={rng.choice(_PARAMS)}"
    return s


def generate(per_class: int = 160, seed: int = 42) -> list[dict]:
    rng = random.Random(seed)
    rows = []
    for label, pool in _POOL.items():
        for _ in range(per_class):
            base = rng.choice(pool)
            rows.append({"text": _augment(base, rng), "label": label, "synthetic": True})
    rng.shuffle(rows)
    return rows


def write_dataset(path: Path | None = None, per_class: int = 160) -> Path:
    path = path or settings.ml.dataset_path
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = generate(per_class)
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    return path


def load_dataset(path: Path | None = None) -> list[dict]:
    path = path or settings.ml.dataset_path
    if not path.exists():
        write_dataset(path)
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def add_labeled_observation(text: str, label: str, synthetic: bool = False,
                            path: Path | None = None) -> None:
    """Append a real (or synthetic) labeled observation for later retraining."""
    path = path or settings.ml.dataset_path
    assert label in CLASSES, f"label must be one of {CLASSES}"
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps({"text": text, "label": label, "synthetic": synthetic}) + "\n")


if __name__ == "__main__":
    p = write_dataset()
    print("wrote", sum(1 for _ in open(p)), "rows to", p)
