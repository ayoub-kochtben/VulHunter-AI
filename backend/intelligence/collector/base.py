"""Reusable, polite collector for public vulnerability knowledge.

Rules enforced here:
- robots.txt is checked and obeyed before any fetch
- only public pages; no auth, no paywalls, no forms
- source attribution (title, url, source, licence) is always preserved
- documents are deduplicated by a content hash
- real public reports are stored with is_synthetic=False; synthetic training items
  must set is_synthetic=True explicitly
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from urllib.parse import urlsplit
from urllib.robotparser import RobotFileParser

import httpx

from backend import db
from backend.config import settings


@dataclass
class IntelDoc:
    title: str
    url: str
    source: str
    category: str                # xss | sqli | idor
    description: str = ""
    root_cause: str = ""
    detection: str = ""
    impact: str = ""
    remediation: str = ""
    published: str | None = None
    license: str | None = None
    indicators: list[str] = field(default_factory=list)
    is_synthetic: bool = False

    def content_hash(self) -> str:
        basis = (self.url + "|" + self.title + "|" + self.description).lower().strip()
        return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:32]


def _robots_ok(url: str) -> bool:
    p = urlsplit(url)
    rp = RobotFileParser()
    rp.set_url(f"{p.scheme}://{p.netloc}/robots.txt")
    try:
        rp.read()
    except Exception:
        return False  # if robots cannot be read, be conservative and skip fetching
    return rp.can_fetch(settings.safety.user_agent, url)


def fetch_public(url: str) -> str | None:
    """Fetch a public page if and only if robots.txt allows it. Returns text or None."""
    if not _robots_ok(url):
        return None
    try:
        with httpx.Client(headers={"User-Agent": settings.safety.user_agent},
                          timeout=20, follow_redirects=True) as c:
            r = c.get(url)
            if r.status_code == 200 and "text/html" in r.headers.get("content-type", ""):
                return r.text
    except httpx.HTTPError:
        return None
    return None


def store_doc(doc: IntelDoc) -> bool:
    """Insert into the intel_documents table (dedup by content hash). True if newly stored."""
    row = {"id": db.new_id(), "content_hash": doc.content_hash(), **asdict(doc),
           "collected_at": db.now_iso()}
    return db.insert("intel_documents", row, or_ignore=True)


def all_docs(category: str | None = None) -> list[dict]:
    if category:
        return db.query("SELECT * FROM intel_documents WHERE category=? ORDER BY collected_at DESC",
                        (category,))
    return db.query("SELECT * FROM intel_documents ORDER BY collected_at DESC")


def counts() -> dict:
    rows = db.query("SELECT category, is_synthetic, COUNT(*) n FROM intel_documents "
                    "GROUP BY category, is_synthetic")
    out: dict = {}
    for r in rows:
        out.setdefault(r["category"], {"real": 0, "synthetic": 0})
        out[r["category"]]["synthetic" if r["is_synthetic"] else "real"] += r["n"]
    return out
