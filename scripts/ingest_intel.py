"""Populate the intel DB and the RAG collections.

Sources ingested:
  1. datasets/raw/seed_reports.json  - curated, attributed public-knowledge summaries
  2. each skill's knowledge/*.md       - curated methodology notes
  3. each skill's reports/sources.json - attribution-only reference links (indexed as short docs)

Everything here is real/curated reference material (is_synthetic=False). Synthetic ML training
data lives separately under datasets/ml and is never mixed into the RAG as if it were a report.

Run:  python -m scripts.ingest_intel
"""
from __future__ import annotations

import json
from pathlib import Path

from backend.config import settings
from backend.core.skill_loader import AVAILABLE_SKILLS, load_meta
from backend.db import init_db
from backend.intelligence.collector.base import IntelDoc, counts, store_doc
from backend.intelligence.rag import store

ROOT = settings.datasets_dir.parent


def ingest_seed() -> int:
    path = settings.datasets_dir / "raw" / "seed_reports.json"
    docs = json.loads(path.read_text(encoding="utf-8"))
    n = 0
    for d in docs:
        doc = IntelDoc(**{k: d[k] for k in d if k in IntelDoc.__dataclass_fields__})
        if store_doc(doc):
            n += 1
    return n


def ingest_skill_assets() -> int:
    n = 0
    for name in AVAILABLE_SKILLS:
        meta = load_meta(name)
        for fname, text in meta["knowledge"].items():
            doc = IntelDoc(title=f"{meta['title']} knowledge: {fname}",
                           url=f"local://skills/{name}/knowledge/{fname}",
                           source="VulnHunter curated knowledge base", category=name,
                           description=text, license="internal", is_synthetic=False,
                           indicators=meta["rules"].get("techniques", []))
            if store_doc(doc):
                n += 1
        for s in meta["public_reports"]:
            doc = IntelDoc(title=s["title"], url=s["url"], source=s["source"], category=name,
                           description=s.get("note", s["title"]), license=s.get("license"),
                           is_synthetic=bool(s.get("is_synthetic", False)),
                           indicators=s.get("indicators", []))
            if store_doc(doc):
                n += 1
    return n


def build_rag() -> dict:
    from backend.intelligence.collector.base import all_docs
    per = {}
    for name in AVAILABLE_SKILLS:
        chunks = 0
        for doc in all_docs(name):
            chunks += store.index_document(doc)
        per[name] = chunks
    return per


def main():
    init_db()
    seed = ingest_seed()
    assets = ingest_skill_assets()
    print(f"Stored {seed} seed reports, {assets} skill knowledge/reference docs.")
    print("Document counts by category:", json.dumps(counts(), indent=2))
    print("Building RAG embeddings (first run downloads the embedding model)...")
    per = build_rag()
    print("Indexed chunks per collection:", per)
    print("RAG stats:", json.dumps(store.stats(), indent=2))


if __name__ == "__main__":
    main()
