"""Prediction helpers: URL and email phishing classification."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List

import numpy as np

from .email_features import (
    SUSPICIOUS_EMAIL_KEYWORDS,
    clean_email_text,
    find_suspicious_phrases,
    locate_phrase_spans,
)
from .url_features import (
    URL_FEATURE_NAMES,
    extract_features,
    suspicious_tokens_in_url,
)


@dataclass
class Prediction:
    label: str          # "phishing" | "suspicious" | "safe"
    is_phishing: bool
    confidence: float   # 0..100, confidence in the predicted class
    probability_phishing: float  # 0..100, probability of phishing
    details: Dict[str, Any]


def _risk_label(prob_phish: float) -> str:
    if prob_phish >= 0.75:
        return "phishing"
    if prob_phish >= 0.45:
        return "suspicious"
    return "safe"


def _recommendation(label: str) -> str:
    if label == "phishing":
        return (
            "High risk detected. Do NOT click, reply, or enter any credentials. "
            "Report the message to your security team and delete it."
        )
    if label == "suspicious":
        return (
            "Some suspicious indicators were found. Verify the sender through a "
            "trusted channel before taking any action, and avoid clicking links."
        )
    return "No strong phishing indicators were detected. Stay cautious as always."


def _calibrated_base_estimator(model):
    calibrated_classifiers = getattr(model, "calibrated_classifiers_", None)
    if calibrated_classifiers:
        return calibrated_classifiers[0].estimator
    return model


def predict_url(url: str, model) -> Prediction:
    url = (url or "").strip()
    if not url:
        raise ValueError("URL is empty")

    feats = np.array([extract_features(url)], dtype=float)
    proba = float(model.predict_proba(feats)[0][1])
    label = _risk_label(proba)
    is_phish = label != "safe"
    confidence = proba if is_phish else (1.0 - proba)

    suspicious = suspicious_tokens_in_url(url)
    feature_row = {name: float(value) for name, value in zip(URL_FEATURE_NAMES, feats[0])}

    try:
        importances = getattr(_calibrated_base_estimator(model), "feature_importances_", None)
        top_features: List[Dict[str, float]] = []
        if importances is not None:
            pairs = list(zip(URL_FEATURE_NAMES, importances, feats[0]))
            pairs.sort(key=lambda p: p[1], reverse=True)
            for name, imp, val in pairs[:6]:
                top_features.append({
                    "feature": name,
                    "importance": float(imp),
                    "value": float(val),
                })
    except Exception:
        top_features = []

    return Prediction(
        label=label,
        is_phishing=is_phish,
        confidence=round(confidence * 100, 2),
        probability_phishing=round(proba * 100, 2),
        details={
            "url": url,
            "suspicious_tokens": suspicious,
            "features": feature_row,
            "top_features": top_features,
            "recommendation": _recommendation(label),
        },
    )


def predict_email(text: str, model) -> Prediction:
    if not text or not text.strip():
        raise ValueError("Email text is empty")

    cleaned = clean_email_text(text)
    proba = float(model.predict_proba([cleaned])[0][1])
    label = _risk_label(proba)
    is_phish = label != "safe"
    confidence = proba if is_phish else (1.0 - proba)

    phrases = find_suspicious_phrases(cleaned)
    spans = locate_phrase_spans(cleaned, phrases)

    top_terms: List[Dict[str, float]] = []
    try:
        base_estimator = _calibrated_base_estimator(model)
        vectorizer = base_estimator.named_steps["tfidf"]
        clf = base_estimator.named_steps["clf"]
        coefs = clf.coef_[0]
        x = vectorizer.transform([cleaned])
        nz = x.nonzero()[1]
        feature_names = vectorizer.get_feature_names_out()
        scored = [(feature_names[i], float(coefs[i] * x[0, i])) for i in nz]
        scored.sort(key=lambda t: t[1], reverse=True)
        for term, weight in scored[:10]:
            if weight <= 0:
                break
            top_terms.append({"term": term, "weight": round(weight, 4)})
    except Exception:
        top_terms = []

    return Prediction(
        label=label,
        is_phishing=is_phish,
        confidence=round(confidence * 100, 2),
        probability_phishing=round(proba * 100, 2),
        details={
            "cleaned_text": cleaned,
            "suspicious_phrases": phrases,
            "highlight_spans": spans,
            "top_terms": top_terms,
            "keyword_dictionary_size": len(SUSPICIOUS_EMAIL_KEYWORDS),
            "recommendation": _recommendation(label),
        },
    )
