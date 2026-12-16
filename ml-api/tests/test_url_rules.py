from __future__ import annotations

import numpy as np
import pytest

from app.predictors import predict_url
from app.url_rules import analyze_url, is_reputable


class FixedProbabilityModel:
    def __init__(self, probability: float = 0.34) -> None:
        self.probability = probability

    def predict_proba(self, features: np.ndarray) -> np.ndarray:
        probabilities = np.full(len(features), self.probability)
        return np.column_stack((1.0 - probabilities, probabilities))


@pytest.fixture
def model() -> FixedProbabilityModel:
    return FixedProbabilityModel()


@pytest.mark.parametrize(
    ("url", "expected_label"),
    [
        ("https://www.daraz.pk", "safe"),
        ("https://github.com/microsoft/vscode", "safe"),
        ("https://www.google.com/search?q=weather", "safe"),
        ("https://www.facebook.com", "safe"),
        ("https://www.hbl.com.pk", "safe"),
        ("http://paypa1-verify-account.com", "phishing"),
        ("http://secure-login.paypa1-verify.com/account", "phishing"),
        ("http://192.168.1.5/login.php", "suspicious"),
        ("http://bit.ly/3xYzAb", "suspicious"),
    ],
)
def test_predict_url_fuses_model_and_rule_findings(
    model: FixedProbabilityModel, url: str, expected_label: str
) -> None:
    prediction = predict_url(url, model)

    assert prediction.label == expected_label
    assert isinstance(prediction.details["ml_probability_phishing"], float)
    assert isinstance(prediction.details["rules"], list)
    assert isinstance(prediction.details["reputable"], bool)
    assert 0.0 <= prediction.probability_phishing <= 99.0
    assert prediction.details["risk_score"] == prediction.probability_phishing


def test_rules_identify_requested_indicators() -> None:
    findings = analyze_url("http://secure-login.paypa1-verify.com/account")

    assert {finding["rule"] for finding in findings} >= {
        "lookalike_domain",
        "suspicious_keywords_with_hyphens",
    }


@pytest.mark.parametrize(
    ("url", "expected_rule"),
    [
        ("http://192.168.1.5/login.php", "ip_host"),
        ("https://xn--pple-43d.com/", "punycode"),
        ("http://paypal@evil.example/", "at_symbol"),
        ("https://bit.ly/3xYzAb", "shortener"),
        ("https://a.b.c.d.example.com/", "many_subdomains"),
        ("http://example.com:8080/", "nonstandard_port"),
        ("https://microsoft.evil.com/", "brand_in_subdomain"),
    ],
)
def test_analyze_url_reports_each_rule(
    url: str, expected_rule: str
) -> None:
    findings = analyze_url(url)

    assert expected_rule in {finding["rule"] for finding in findings}
    assert all(
        finding["severity"] in {"low", "medium", "high"}
        and set(finding) == {"rule", "severity", "message"}
        for finding in findings
    )


def test_shared_hosting_is_not_reputable() -> None:
    assert not is_reputable("https://project.github.io")
    assert not is_reputable("https://sites.google.com/view/project")


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/microsoft/vscode",
        "https://evil.com/?next=paypal",
    ],
)
def test_brand_in_subdomain_ignores_path_and_query(url: str) -> None:
    findings = analyze_url(url)

    assert "brand_in_subdomain" not in {finding["rule"] for finding in findings}


def test_shortener_does_not_receive_reputation_discount(
    model: FixedProbabilityModel,
) -> None:
    prediction = predict_url("http://bit.ly/3xYzAb", model)

    assert prediction.details["reputable"] is True
    assert prediction.probability_phishing == 46.0


def test_fused_probability_is_capped_at_99_percent() -> None:
    model = FixedProbabilityModel(probability=1.0)
    prediction = predict_url("http://secure-login.paypa1-verify.com/account", model)

    assert prediction.probability_phishing == 99.0
    assert prediction.details["risk_score"] == 99.0
