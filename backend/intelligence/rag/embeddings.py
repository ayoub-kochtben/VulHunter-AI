"""Embedding backends. Lazy-loaded so the API can start without the model, and so the
GPU is left free for the LLM (sentence-transformers runs on CPU by default here)."""
from __future__ import annotations

import threading
from functools import lru_cache

from backend.config import settings

_lock = threading.Lock()


class EmbeddingError(RuntimeError):
    pass


@lru_cache
def _st_model():
    from sentence_transformers import SentenceTransformer
    return SentenceTransformer(settings.embedding.model, device=settings.embedding.device)


def embed(texts: list[str]) -> list[list[float]]:
    if not texts:
        return []
    provider = settings.embedding.provider
    with _lock:
        if provider == "sentence-transformers":
            vecs = _st_model().encode(texts, normalize_embeddings=True,
                                      convert_to_numpy=True, show_progress_bar=False)
            return vecs.tolist()
        if provider == "ollama":
            import httpx
            out = []
            with httpx.Client(base_url=settings.llm.base_url, timeout=120) as c:
                for t in texts:
                    r = c.post("/api/embeddings",
                               json={"model": settings.embedding.ollama_model, "prompt": t})
                    r.raise_for_status()
                    out.append(r.json()["embedding"])
            return out
    raise EmbeddingError(f"unknown embedding provider '{provider}'")


def embedding_info() -> dict:
    return {"provider": settings.embedding.provider,
            "model": settings.embedding.model if settings.embedding.provider == "sentence-transformers"
            else settings.embedding.ollama_model,
            "device": settings.embedding.device}
