"""URL feature extraction for the phishing URL classifier.

Extracts numerical and lexical features commonly reported in the
phishing-detection literature (PhishTank / UCI studies):
lexical counts, suspicious-token presence, domain structure, and
obfuscation hints. Returns a fixed-order feature vector so the same
extractor can be reused at training and inference time.
"""

from __future__ import annotations

import math
import re
from typing import List, Tuple
from urllib.parse import ParseResult, urlparse

import tldextract


class InvalidURLError(ValueError):
    """Raised when a URL cannot be parsed for feature extraction."""


def safe_port(parsed: ParseResult) -> int | None:
    try:
        return parsed.port
    except ValueError:
        return None


SUSPICIOUS_URL_TOKENS: Tuple[str, ...] = (
    "login", "verify", "account", "secure", "update", "banking", "confirm",
    "signin", "password", "credential", "wallet", "bitcoin", "bonus",
    "free", "gift", "win", "prize", "click", "webscr", "paypal", "ebay",
    "apple", "microsoft", "amazon", "support", "admin", "invoice", "pay",
    "unlock", "reset", "verification", "authenticate",
)

SHORTENERS: Tuple[str, ...] = (
    "bit.ly", "goo.gl", "tinyurl.com", "ow.ly", "t.co", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorte.st", "adf.ly", "bc.vc", "soo.gd",
)

URL_FEATURE_NAMES: Tuple[str, ...] = (
    "url_length",
    "hostname_length",
    "path_length",
    "num_dots",
    "num_hyphens",
    "num_at",
    "num_question",
    "num_equals",
    "num_ampersand",
    "num_percent",
    "num_slash",
    "num_digits",
    "digit_ratio",
    "num_subdomains",
    "has_ip",
    "has_https",
    "has_port",
    "is_shortener",
    "suspicious_token_count",
    "tld_length",
    "entropy",
    "has_punycode",
    "has_double_slash_in_path",
    "hostname_has_digits",
)


_IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _normalize(url: str) -> str:
    url = url.strip()
    if not re.match(r"^[a-zA-Z]+://", url):
        url = "http://" + url
    return url


def suspicious_tokens_in_url(url: str) -> List[str]:
    """Return the list of suspicious tokens found in a URL (case-insensitive)."""
    low = url.lower()
    found: List[str] = []
    for tok in SUSPICIOUS_URL_TOKENS:
        if tok in low:
            found.append(tok)
    return found


def extract_features(url: str) -> List[float]:
    """Extract a fixed-order feature vector from a single URL."""
    raw = url
    url = _normalize(url)
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        port = safe_port(parsed)
        path = parsed.path or ""
        ext = tldextract.extract(url)
    except ValueError as exc:
        raise InvalidURLError("Invalid URL: unable to parse URL syntax") from exc
    tld = ext.suffix or ""
    subdomain = ext.subdomain or ""

    num_subdomains = len([p for p in subdomain.split(".") if p]) if subdomain else 0
    digits = sum(c.isdigit() for c in raw)

    features = [
        float(len(raw)),
        float(len(hostname)),
        float(len(path)),
        float(raw.count(".")),
        float(raw.count("-")),
        float(raw.count("@")),
        float(raw.count("?")),
        float(raw.count("=")),
        float(raw.count("&")),
        float(raw.count("%")),
        float(raw.count("/")),
        float(digits),
        float(digits / max(1, len(raw))),
        float(num_subdomains),
        float(1.0 if _IP_RE.match(hostname) else 0.0),
        float(1.0 if parsed.scheme == "https" else 0.0),
        float(1.0 if port else 0.0),
        float(1.0 if hostname.lower() in SHORTENERS else 0.0),
        float(len(suspicious_tokens_in_url(raw))),
        float(len(tld)),
        float(_shannon_entropy(raw)),
        float(1.0 if "xn--" in hostname.lower() else 0.0),
        float(1.0 if "//" in path else 0.0),
        float(1.0 if any(c.isdigit() for c in hostname) else 0.0),
    ]
    return features
