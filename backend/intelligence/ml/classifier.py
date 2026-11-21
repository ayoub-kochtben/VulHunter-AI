"""Observation classifier: TF-IDF + Logistic Regression (scikit-learn).

Purpose: help PRIORITIZE textual security observations by likely category. A prediction is a
hint, never proof — the correlation engine treats it as one weak signal among several.

The model is optional: if the file is missing or sklearn/joblib fail, predictions return None
and the rest of the system keeps working.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.config import settings
from backend.intelligence.ml.dataset import CLASSES, load_dataset

_PIPELINE = None
_LOAD_TRIED = False


def _build_pipeline():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    return Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=1, sublinear_tf=True,
                                  token_pattern=r"(?u)\b\w[\w/=.:{}-]+\b")),
        ("clf", LogisticRegression(max_iter=1000, C=4.0, class_weight="balanced")),
    ])


def train(dataset_path: Path | None = None, save: bool = True) -> dict[str, Any]:
    """Train with an honest stratified held-out split and return real metrics."""
    import joblib
    from sklearn.metrics import (classification_report, confusion_matrix,
                                 f1_score, precision_score, recall_score, accuracy_score)
    from sklearn.model_selection import train_test_split

    rows = load_dataset(dataset_path)
    X = [r["text"] for r in rows]
    y = [r["label"] for r in rows]
    Xtr, Xte, ytr, yte = train_test_split(
        X, y, test_size=settings.ml.test_size, random_state=settings.ml.random_state, stratify=y)
    pipe = _build_pipeline()
    pipe.fit(Xtr, ytr)
    yp = pipe.predict(Xte)
    labels = sorted(set(y))
    metrics = {
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "n_total": len(rows), "n_train": len(Xtr), "n_test": len(Xte),
        "classes": labels,
        "synthetic_fraction": round(sum(bool(r.get("synthetic")) for r in rows) / len(rows), 3),
        "accuracy": round(accuracy_score(yte, yp), 4),
        "precision_macro": round(precision_score(yte, yp, average="macro", zero_division=0), 4),
        "recall_macro": round(recall_score(yte, yp, average="macro", zero_division=0), 4),
        "f1_macro": round(f1_score(yte, yp, average="macro", zero_division=0), 4),
        "confusion_matrix": {"labels": labels,
                             "matrix": confusion_matrix(yte, yp, labels=labels).tolist()},
        "per_class": classification_report(yte, yp, output_dict=True, zero_division=0),
        "note": "Metrics from a held-out split of a mostly SYNTHETIC bootstrap dataset; they measure "
                "separability of templated examples, not real-world field accuracy.",
    }
    if save:
        settings.ml.model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(pipe, settings.ml.model_path)
        settings.ml.metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
        global _PIPELINE, _LOAD_TRIED
        _PIPELINE, _LOAD_TRIED = pipe, True
    return metrics


def _load():
    global _PIPELINE, _LOAD_TRIED
    if _PIPELINE is not None or _LOAD_TRIED:
        return _PIPELINE
    _LOAD_TRIED = True
    try:
        import joblib
        if settings.ml.model_path.exists():
            _PIPELINE = joblib.load(settings.ml.model_path)
    except Exception:
        _PIPELINE = None
    return _PIPELINE


def available() -> bool:
    return _load() is not None


def predict(text: str) -> dict[str, Any] | None:
    pipe = _load()
    if pipe is None or not text.strip():
        return None
    proba = pipe.predict_proba([text])[0]
    classes = list(pipe.named_steps["clf"].classes_)
    ranked = sorted(zip(classes, proba), key=lambda kv: kv[1], reverse=True)
    top_label, top_p = ranked[0]
    label = top_label if top_p >= settings.ml.min_confidence else "unknown"
    return {"label": label, "raw_label": top_label, "confidence": round(float(top_p), 4),
            "probabilities": {c: round(float(p), 4) for c, p in ranked},
            "below_threshold": bool(top_p < settings.ml.min_confidence)}


def load_metrics() -> dict[str, Any] | None:
    if settings.ml.metrics_path.exists():
        return json.loads(settings.ml.metrics_path.read_text(encoding="utf-8"))
    return None


def status() -> dict[str, Any]:
    m = load_metrics()
    return {"available": available(), "classes": CLASSES,
            "model_path": str(settings.ml.model_path),
            "trained_at": m.get("trained_at") if m else None,
            "accuracy": m.get("accuracy") if m else None,
            "f1_macro": m.get("f1_macro") if m else None}
