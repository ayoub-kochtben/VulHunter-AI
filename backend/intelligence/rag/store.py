"""RAG store over ChromaDB. One collection per vulnerability category (xss/sqli/idor).

Similarity to a public report is retrieval context only — never evidence that the target is
vulnerable. The orchestrator passes retrieved text to the LLM and cites sources in the report.
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Any

import chromadb
from chromadb.config import Settings as ChromaSettings

from backend.config import settings
from backend.intelligence.rag.embeddings import embed


@lru_cache
def _client():
    return chromadb.PersistentClient(path=str(settings.rag.persist_dir),
                                     settings=ChromaSettings(anonymized_telemetry=False))


def _collection(category: str):
    name = settings.rag.collections.get(category)
    if not name:
        raise ValueError(f"no RAG collection for category '{category}'")
    return _client().get_or_create_collection(name=name, metadata={"hnsw:space": "cosine"})


def chunk_text(text: str, size: int | None = None, overlap: int | None = None) -> list[str]:
    size = size or settings.rag.chunk_size
    overlap = overlap or settings.rag.chunk_overlap
    paras = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    chunks, cur = [], ""
    for p in paras:
        if len(cur) + len(p) + 2 <= size:
            cur = f"{cur}\n\n{p}" if cur else p
        else:
            if cur:
                chunks.append(cur)
            if len(p) <= size:
                cur = p
            else:
                for i in range(0, len(p), size - overlap):
                    chunks.append(p[i:i + size])
                cur = ""
    if cur:
        chunks.append(cur)
    return chunks or ([text.strip()] if text.strip() else [])


def index_document(doc: dict[str, Any]) -> int:
    """Index one intel document into its category collection. Returns #chunks added."""
    category = doc["category"]
    col = _collection(category)
    body_parts = [doc.get(k) for k in ("title", "description", "root_cause", "detection",
                                       "impact", "remediation")]
    body = "\n\n".join(p for p in body_parts if p)
    chunks = chunk_text(body)
    if not chunks:
        return 0
    ids = [f"{doc['id']}:{i}" for i in range(len(chunks))]
    meta = {"doc_id": doc["id"], "title": doc.get("title", ""), "url": doc.get("url", ""),
            "source": doc.get("source", ""), "category": category,
            "is_synthetic": bool(doc.get("is_synthetic", False))}
    col.upsert(ids=ids, documents=chunks,
               embeddings=embed(chunks),
               metadatas=[{**meta, "chunk": i} for i in range(len(chunks))])
    return len(chunks)


def search(category: str, query: str, top_k: int | None = None,
           include_synthetic: bool = True) -> list[dict[str, Any]]:
    col = _collection(category)
    if col.count() == 0:
        return []
    top_k = top_k or settings.rag.top_k
    where = None if include_synthetic else {"is_synthetic": False}
    res = col.query(query_embeddings=embed([query]), n_results=min(top_k, col.count()),
                    where=where, include=["documents", "metadatas", "distances"])
    out = []
    for doc, meta, dist in zip(res["documents"][0], res["metadatas"][0], res["distances"][0]):
        out.append({"text": doc, "title": meta.get("title"), "url": meta.get("url"),
                    "source": meta.get("source"), "is_synthetic": meta.get("is_synthetic", False),
                    "similarity": round(1 - dist, 4), "doc_id": meta.get("doc_id")})
    return out


def stats() -> dict[str, Any]:
    out = {}
    for cat, name in settings.rag.collections.items():
        try:
            out[cat] = _client().get_or_create_collection(name=name).count()
        except Exception:
            out[cat] = 0
    return {"collections": out, "persist_dir": str(settings.rag.persist_dir)}
