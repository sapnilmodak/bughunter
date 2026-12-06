"""Local embedding-based semantic similarity for MITRE technique selection.

Uses a small ONNX sentence-embedding model via `fastembed`, which runs
fully on-device (CPU) after a one-time model download - no threat-model or
intake text is ever sent to a third-party API, which matters here since
that text can describe a client engagement's real architecture.

This is a ranking *enhancement* layered on top of the tag/context-overlap
scoring in mitre_catalog.py, never a hard requirement: if fastembed isn't
installed, the model can't be downloaded (air-gapped environment with no
prior cache), or inference fails for any reason, `available` reports False
and callers fall back to pure tag-overlap ranking without error.
"""

from __future__ import annotations

import math
import os
from typing import Any, Dict, List, Optional, Sequence

DEFAULT_MODEL_NAME = os.getenv("SIORF_SEMANTIC_MATCH_MODEL", "BAAI/bge-small-en-v1.5")


def _cosine(a: Sequence[float], b: Sequence[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    norm_a = math.sqrt(sum(x * x for x in a))
    norm_b = math.sqrt(sum(y * y for y in b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


class SemanticMatcher:
    """Lazy-loaded local embedding model with an in-memory technique cache."""

    def __init__(self, model_name: str = DEFAULT_MODEL_NAME):
        self.model_name = model_name
        self._model: Any = None
        self._load_failed = False
        self._technique_vectors: Dict[str, List[float]] = {}

    def _ensure_model(self) -> Any:
        if self._model is not None or self._load_failed:
            return self._model
        try:
            from fastembed import TextEmbedding

            self._model = TextEmbedding(model_name=self.model_name)
        except Exception:
            self._load_failed = True
            self._model = None
        return self._model

    @property
    def available(self) -> bool:
        return self._ensure_model() is not None

    def _embed(self, texts: Sequence[str]) -> List[List[float]]:
        model = self._ensure_model()
        if model is None:
            return []
        try:
            return [list(vector) for vector in model.embed(list(texts))]
        except Exception:
            return []

    def index_techniques(self, techniques: Sequence[Dict[str, Any]]) -> None:
        """Embed and cache any technique not already indexed. Cheap no-op on
        repeat calls once the catalog is warm."""
        if not self.available:
            return
        missing = [t for t in techniques if t["technique_id"] not in self._technique_vectors]
        if not missing:
            return
        texts = [f"{t['name']}: {t.get('description') or ''}".strip() for t in missing]
        vectors = self._embed(texts)
        for technique, vector in zip(missing, vectors):
            self._technique_vectors[technique["technique_id"]] = vector

    def rank(self, query_text: str, technique_ids: Sequence[str]) -> Dict[str, float]:
        """Cosine similarity of `query_text` against each already-indexed
        technique_id. Unknown/unindexed ids are simply omitted (score 0)."""
        if not query_text.strip():
            return {}
        query_vectors = self._embed([query_text])
        if not query_vectors:
            return {}
        query_vector = query_vectors[0]
        scores: Dict[str, float] = {}
        for technique_id in technique_ids:
            vector = self._technique_vectors.get(technique_id)
            if vector is not None:
                scores[technique_id] = _cosine(query_vector, vector)
        return scores


_matcher: Optional[SemanticMatcher] = None


def get_semantic_matcher() -> SemanticMatcher:
    global _matcher
    if _matcher is None:
        _matcher = SemanticMatcher()
    return _matcher
