"""Vocabulary coverage helpers for the saved email TF-IDF model."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import joblib


ROOT_DIR = Path(__file__).resolve().parent.parent
EMAIL_MODEL_PATH = ROOT_DIR / "models" / "email_model.joblib"


@lru_cache(maxsize=1)
def load_email_vectorizer():
    if not EMAIL_MODEL_PATH.is_file():
        raise FileNotFoundError(
            f"Saved email model not found: {EMAIL_MODEL_PATH.relative_to(ROOT_DIR)}"
        )
    model = joblib.load(EMAIL_MODEL_PATH)
    calibrated_classifiers = getattr(model, "calibrated_classifiers_", None)
    if not calibrated_classifiers:
        raise ValueError(
            "Saved email model does not expose a fitted TF-IDF classifier"
        )
    estimator = calibrated_classifiers[0].estimator
    vectorizer = getattr(estimator, "named_steps", {}).get("tfidf")
    if vectorizer is None or not hasattr(vectorizer, "vocabulary_"):
        raise ValueError(
            "Saved email model does not contain a fitted TF-IDF vectorizer"
        )
    return vectorizer


def _resolve_vectorizer(model_or_vectorizer=None):
    if model_or_vectorizer is None:
        return load_email_vectorizer()

    calibrated_classifiers = getattr(
        model_or_vectorizer, "calibrated_classifiers_", None
    )
    if calibrated_classifiers:
        estimator = calibrated_classifiers[0].estimator
        vectorizer = getattr(estimator, "named_steps", {}).get("tfidf")
        if vectorizer is not None and hasattr(vectorizer, "vocabulary_"):
            return vectorizer
    elif hasattr(model_or_vectorizer, "vocabulary_"):
        return model_or_vectorizer

    return load_email_vectorizer()


def text_vocab_coverage_and_unknown_tokens(
    cleaned_text: str, model_or_vectorizer=None
) -> tuple[float, int]:
    """Return vocabulary coverage and the count of unknown word tokens."""
    vectorizer = _resolve_vectorizer(model_or_vectorizer)
    vocabulary = vectorizer.vocabulary_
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
