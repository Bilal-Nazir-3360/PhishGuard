from __future__ import annotations

import numpy as np

from app.email_analysis import analyze_email
from app.predictors import predict_email


class FixedProbabilityModel:
    def __init__(self, probability: float) -> None:
        self.probability = probability

    def predict_proba(self, values: list[str] | np.ndarray) -> np.ndarray:
        probabilities = np.full(len(values), self.probability)
        return np.column_stack((1.0 - probabilities, probabilities))


def test_clean_newsletter_with_matching_link_is_safe() -> None:
    raw_email = """From: Example News <newsletter@example.com>
Subject: Your weekly update
Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass
MIME-Version: 1.0
Content-Type: text/html; charset="utf-8"

<html><body><p>Here is your weekly update.</p>
<a href="https://example.com/news">https://example.com/news</a>
</body></html>"""

    prediction = predict_email(
        raw_email,
        FixedProbabilityModel(0.05),
        FixedProbabilityModel(0.05),
    )

    assert prediction.label == "safe"
    assert prediction.details["auth"] == {
        "spf": "pass",
        "dkim": "pass",
        "dmarc": "pass",
    }
    assert prediction.details["findings"] == []
    assert prediction.details["links"] == [{
        "url": "https://example.com/news",
        "display_url": "hxxps://example[.]com/news",
        "label": "safe",
        "probability": 1.75,
    }]
    assert prediction.details["risk_score"] == prediction.probability_phishing


def test_phishing_email_reports_headers_mismatch_and_spoofing() -> None:
    raw_email = """From: PayPal Support <account@example.com>
Reply-To: reply@evil-site.ru
Return-Path: <bounce@evil-site.ru>
Subject: Verify your account
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=evil-site.ru; dkim=fail; dmarc=fail
Received-SPF: fail (mx.example.com: rejected)
MIME-Version: 1.0
Content-Type: text/html; charset="utf-8"

<html><body><p>Verify your account immediately.</p>
<a href="https://evil-site.ru/sign-in">https://paypal.com/security</a>
</body></html>"""

    prediction = predict_email(
        raw_email,
        FixedProbabilityModel(0.05),
        FixedProbabilityModel(0.90),
    )
    findings = prediction.details["findings"]
    rules = {finding["rule"] for finding in findings}

    assert prediction.label == "phishing"
    assert {
        "link_text_mismatch",
        "spf_fail",
        "dkim_fail",
        "dmarc_fail",
        "reply_to_mismatch",
        "return_path_mismatch",
        "display_name_spoofing",
    } <= rules
    assert any(
        "paypal.com" in reason and "evil-site.ru" in reason
        for reason in prediction.details["reasons"]
    )
    assert prediction.details["links"][0]["display_url"] == (
        "hxxps://evil-site[.]ru/sign-in"
    )
    assert prediction.probability_phishing == prediction.details["risk_score"]
    assert prediction.probability_phishing <= 99.0


def test_plain_text_email_without_headers_has_none_auth_status() -> None:
    text = "Hello. Please see https://example.com/info for the weekly summary."

    analysis = analyze_email(text)
    prediction = predict_email(
        text,
        FixedProbabilityModel(0.10),
        FixedProbabilityModel(0.05),
    )

    assert analysis["auth"] == {
        "spf": "none",
        "dkim": "none",
        "dmarc": "none",
    }
    assert analysis["findings"] == []
    assert analysis["visible_text"] == text
    assert len(prediction.details["links"]) == 1
    assert prediction.label == "safe"


def test_risky_attachment_in_headers_is_reported() -> None:
    analysis = analyze_email(
        "From: Sender <sender@example.com>\n"
        "Subject: Password for your file\n"
        "X-Attachment-Name: archive.zip\n\n"
        "The password is example-only."
    )

    assert "risky_attachment" in {
        finding["rule"] for finding in analysis["findings"]
    }


def test_risky_mime_attachment_is_reported() -> None:
    raw_email = """From: Sender <sender@example.com>
Subject: A file for you
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="mail-boundary"

--mail-boundary
Content-Type: text/plain; charset="utf-8"

Please review the attached file.
--mail-boundary
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="invoice.exe"
Content-Transfer-Encoding: base64

ZXhhbXBsZQ==
--mail-boundary--"""

    analysis = analyze_email(raw_email)

    assert "risky_attachment" in {
        finding["rule"] for finding in analysis["findings"]
    }


def test_email_analysis_limits_links_to_twenty() -> None:
    text = " ".join(f"https://example{index}.com/info" for index in range(25))

    analysis = analyze_email(text)

    assert len(analysis["links"]) == 20
