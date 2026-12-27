"""Vocabulary coverage helpers for the saved email TF-IDF model."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from threading import Lock
from typing import Any

import joblib


ROOT_DIR = Path(__file__).resolve().parent.parent
EMAIL_MODEL_PATH = ROOT_DIR / "models" / "email_model.joblib"
_VECTOR_CACHE_LOCK = Lock()


class _VectorizerCache:
    def __init__(self, vectorizer: Any) -> None:
        self.vectorizer = vectorizer
        self.feature_names: Any | None = None
        self.vocabulary: frozenset[str] | None = None


_VECTOR_CACHE: dict[int, _VectorizerCache] = {}


def _vectorizer_cache(vectorizer: Any) -> _VectorizerCache:
    cache_key = id(vectorizer)
    cached = _VECTOR_CACHE.get(cache_key)
    if cached is None or cached.vectorizer is not vectorizer:
        cached = _VectorizerCache(vectorizer)
        _VECTOR_CACHE[cache_key] = cached
    return cached


def get_feature_names(vectorizer: Any) -> Any:
    with _VECTOR_CACHE_LOCK:
        cached = _vectorizer_cache(vectorizer)
        if cached.feature_names is None:
            cached.feature_names = vectorizer.get_feature_names_out()
        return cached.feature_names


def _get_vocabulary(vectorizer: Any) -> frozenset[str]:
    with _VECTOR_CACHE_LOCK:
        cached = _vectorizer_cache(vectorizer)
        if cached.vocabulary is None:
            cached.vocabulary = frozenset(vectorizer.vocabulary_)
        return cached.vocabulary


@lru_cache(maxsize=1)
def load_email_vectorizer():
    if not EMAIL_MODEL_PATH.is_file():
        raise FileNotFoundError(
            f"Saved email model not found: {EMAIL_MODEL_PATH.relative_to(ROOT_DIR)}"
        )
    model = joblib.load(EMAIL_MODEL_PATH)
    vectorizer = _vectorizer_from_model(model)
    if vectorizer is None or not hasattr(vectorizer, "vocabulary_"):
        raise ValueError(
            "Saved email model does not contain a fitted TF-IDF vectorizer"
        )
    return vectorizer


def _vectorizer_from_model(model):
    vectorizer = getattr(model, "named_steps", {}).get("tfidf")
    if vectorizer is not None:
        return vectorizer

    calibrated_classifiers = getattr(model, "calibrated_classifiers_", None)
    if calibrated_classifiers:
        estimator = calibrated_classifiers[0].estimator
        return getattr(estimator, "named_steps", {}).get("tfidf")
    return None


def _resolve_vectorizer(model_or_vectorizer=None):
    if model_or_vectorizer is None:
        return load_email_vectorizer()

    vectorizer = _vectorizer_from_model(model_or_vectorizer)
    if vectorizer is not None and hasattr(vectorizer, "vocabulary_"):
        return vectorizer
    if hasattr(model_or_vectorizer, "vocabulary_"):
        return model_or_vectorizer

    return load_email_vectorizer()


def text_vocab_coverage_and_unknown_tokens(
    cleaned_text: str, model_or_vectorizer=None
) -> tuple[float, int]:
    """Return vocabulary coverage and the count of unknown word tokens."""
    vectorizer = _resolve_vectorizer(model_or_vectorizer)
    vocabulary = _get_vocabulary(vectorizer)
    preprocess = vectorizer.build_preprocessor()
    tokenize = vectorizer.build_tokenizer()
    tokens = tokenize(preprocess(cleaned_text))
    covered = sum(token in vocabulary for token in tokens)
    unknown_tokens = len(tokens) - covered
    coverage = covered / len(tokens) if tokens else 0.0
    return coverage, unknown_tokens


def text_vocab_coverage(cleaned_text: str, model_or_vectorizer=None) -> float:
    """Return the share of vectorizer-tokenized words in the email vocabulary."""
    coverage, _ = text_vocab_coverage_and_unknown_tokens(
        cleaned_text, model_or_vectorizer
    )
    return coverage
