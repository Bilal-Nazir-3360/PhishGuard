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
from .email_analysis import analyze_email
from .config import COVERAGE_REVIEW_THRESHOLD, MIN_UNKNOWN_TOKENS_FOR_REVIEW
from .email_vocab import get_feature_names, text_vocab_coverage_and_unknown_tokens
from .url_features import (
    URL_FEATURE_NAMES,
    extract_features,
    suspicious_tokens_in_url,
)
from .url_rules import analyze_url, is_reputable


_RULE_SEVERITY_WEIGHTS = {"high": 0.25, "medium": 0.12, "low": 0.05}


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
    ml_proba = float(model.predict_proba(feats)[0][1])
    rules = analyze_url(url)
    reputable = is_reputable(url)
    has_high_severity = any(rule["severity"] == "high" for rule in rules)
    has_shortener = any(rule["rule"] == "shortener" for rule in rules)
    final_proba = ml_proba * (
        0.35 if reputable and not has_high_severity and not has_shortener else 1.0
    )
    final_proba += sum(_RULE_SEVERITY_WEIGHTS[rule["severity"]] for rule in rules)
    final_proba = min(0.99, max(0.0, final_proba))
    risk_score = round(final_proba * 100, 2)
    label = _risk_label(final_proba)
    is_phish = label != "safe"
    confidence = final_proba if is_phish else (1.0 - final_proba)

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
        probability_phishing=risk_score,
        details={
            "url": url,
            "ml_probability_phishing": round(ml_proba * 100, 2),
            "rules": rules,
            "reputable": reputable,
            "risk_score": risk_score,
            "suspicious_tokens": suspicious,
            "features": feature_row,
            "top_features": top_features,
            "recommendation": _recommendation(label),
        },
    )


def predict_email(text: str, model, url_model=None) -> Prediction:
    if not text or not text.strip():
        raise ValueError("Email text is empty")

    analysis = analyze_email(text)
    cleaned = clean_email_text(analysis["visible_text"])
    coverage, unknown_tokens = text_vocab_coverage_and_unknown_tokens(
        cleaned, model
    )
    needs_review = (
        coverage < COVERAGE_REVIEW_THRESHOLD
        and unknown_tokens >= MIN_UNKNOWN_TOKENS_FOR_REVIEW
        and len(cleaned.split()) >= 5
    )
    ml_proba = float(model.predict_proba([cleaned])[0][1])
    links: List[Dict[str, Any]] = []
    findings = list(analysis["findings"])
    if analysis["links"] and url_model is None:
        raise ValueError("A URL model is required to analyze email links")
    link_probabilities: list[float] = []
    for link in analysis["links"]:
        link_prediction = predict_url(link["url"], url_model)
        links.append({
            "url": link["url"],
            "display_url": link["display_url"],
            "label": link_prediction.label,
            "probability": link_prediction.probability_phishing,
        })
        link_probabilities.append(link_prediction.probability_phishing / 100)
        findings.extend(link_prediction.details["rules"])

    short_text = len(cleaned.split()) < 40
    has_risky_links = any(link["label"] != "safe" for link in links)
    adjusted_ml_proba = ml_proba
    if short_text and not findings and not has_risky_links:
        adjusted_ml_proba = (adjusted_ml_proba + 0.5) / 2

    auth = analysis["auth"]
    authentication_passed = (
        auth["dmarc"] == "pass"
        or (auth["spf"] == "pass" and auth["dkim"] == "pass")
    )
    sender_domain = analysis["from_domain"]
    sender_is_reputable = bool(sender_domain and is_reputable(sender_domain))
    all_links_safe = all(link["label"] == "safe" for link in links)
    trusted_sender = (
        authentication_passed
        and sender_is_reputable
        and not findings
        and all_links_safe
    )
    if trusted_sender:
        adjusted_ml_proba *= 0.4

    final_proba = adjusted_ml_proba + sum(
        _RULE_SEVERITY_WEIGHTS[finding["severity"]] for finding in findings
    )
    if link_probabilities:
        final_proba = max(final_proba, 0.8 * max(link_probabilities))
    final_proba = min(0.99, max(0.0, final_proba))
    risk_score = round(final_proba * 100, 2)
    label = _risk_label(final_proba)
    is_phish = label != "safe"
    confidence = final_proba if is_phish else (1.0 - final_proba)
    reasons = [finding["message"] for finding in findings]
    if trusted_sender:
        reasons.append("Sender authentication passed and all links look safe.")

    phrases = find_suspicious_phrases(cleaned)
    spans = locate_phrase_spans(cleaned, phrases)

    top_terms: List[Dict[str, float]] = []
    try:
        model_steps = getattr(model, "named_steps", {})
        if "tfidf" in model_steps and "clf" in model_steps:
            vectorizer = model_steps["tfidf"]
            clf = _calibrated_base_estimator(model_steps["clf"])
        else:
            base_estimator = _calibrated_base_estimator(model)
            vectorizer = base_estimator.named_steps["tfidf"]
            clf = base_estimator.named_steps["clf"]
        coefs = clf.coef_[0]
        x = vectorizer.transform([cleaned])
        nz = x.nonzero()[1]
        feature_names = get_feature_names(vectorizer)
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
        probability_phishing=risk_score,
        details={
            "cleaned_text": cleaned,
            "coverage": round(coverage, 3),
            "unknown_tokens": unknown_tokens,
            "needs_review": needs_review,
            "review_reason": (
                "Most of this text uses words the model has not seen (for example "
                "a language it was not trained on), so the score is unreliable."
                if needs_review
                else None
            ),
            "suspicious_phrases": phrases,
            "highlight_spans": spans,
            "top_terms": top_terms,
            "keyword_dictionary_size": len(SUSPICIOUS_EMAIL_KEYWORDS),
            "ml_probability_phishing": round(ml_proba * 100, 2),
            "findings": findings,
            "links": links,
            "auth": auth,
            "risk_score": risk_score,
            "reasons": reasons,
            "short_text": short_text,
            "recommendation": _recommendation(label),
        },
    )
