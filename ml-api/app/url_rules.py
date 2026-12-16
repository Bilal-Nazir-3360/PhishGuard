"""Rule-based URL findings and local domain reputation checks."""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from pathlib import Path
from urllib.parse import SplitResult, urlsplit

import tldextract


_REPUTATION_PATH = Path(__file__).resolve().parents[1] / "data" / "reputation_top100k.txt"
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())
_SHORTENERS = frozenset({
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "ow.ly",
    "buff.ly",
    "cutt.ly",
})
_SHARED_HOSTING_DOMAINS = frozenset({
    "github.io",
    "blogspot.com",
    "weebly.com",
    "wixsite.com",
    "netlify.app",
    "vercel.app",
    "herokuapp.com",
    "pages.dev",
    "sites.google.com",
    "firebaseapp.com",
})
_BRAND_DOMAINS = {
    "paypal": {"paypal.com"},
    "google": {"google.com", "google.co.uk", "google.com.pk"},
    "microsoft": {"microsoft.com"},
    "apple": {"apple.com"},
    "amazon": {"amazon.com", "amazon.co.uk"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "netflix": {"netflix.com"},
    "daraz": {"daraz.pk", "daraz.com.bd", "daraz.com.np"},
    "hbl": {"hbl.com.pk"},
    "ubl": {"ubl.com.pk"},
    "easypaisa": {"easypaisa.com.pk"},
    "jazzcash": {"jazzcash.com.pk"},
    "ebay": {"ebay.com"},
    "linkedin": {"linkedin.com"},
    "twitter": {"twitter.com", "x.com"},
    "whatsapp": {"whatsapp.com"},
    "youtube": {"youtube.com"},
    "yahoo": {"yahoo.com"},
    "outlook": {"outlook.com", "live.com"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com"},
    "samsung": {"samsung.com"},
    "tiktok": {"tiktok.com"},
    "spotify": {"spotify.com"},
    "steam": {"steampowered.com"},
    "discord": {"discord.com"},
    "telegram": {"telegram.org"},
    "bankalfalah": {"bankalfalah.com"},
    "meezan": {"meezanbank.com"},
    "alliedbank": {"abl.com"},
    "mcb": {"mcb.com.pk"},
    "standardchartered": {"sc.com", "standardchartered.com"},
    "hsbc": {"hsbc.com"},
    "chase": {"chase.com"},
    "citibank": {"citi.com"},
    "wellsfargo": {"wellsfargo.com"},
    "capitalone": {"capitalone.com"},
    "venmo": {"venmo.com"},
    "wise": {"wise.com"},
    "stripe": {"stripe.com"},
    "payoneer": {"payoneer.com"},
    "skrill": {"skrill.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "wordpress": {"wordpress.com"},
    "github": {"github.com"},
    "zoom": {"zoom.us"},
}
_BRANDS = tuple(_BRAND_DOMAINS)
_SUSPICIOUS_KEYWORDS = (
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "confirm",
    "bank",
)


def _parse_url(url: str) -> SplitResult:
    candidate = url.strip()
    if "://" not in candidate:
        candidate = "http://" + candidate
    return urlsplit(candidate)


def _host_and_registered_domain(url: str) -> tuple[str, str]:
    parsed = _parse_url(url)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    extracted = _TLD_EXTRACT(hostname)
    registered_domain = ".".join(
        part for part in (extracted.domain, extracted.suffix) if part
    ).lower()
    if not registered_domain:
        registered_domain = hostname
    return hostname, registered_domain


def _edit_distance_at_most_two(left: str, right: str) -> bool:
    if abs(len(left) - len(right)) > 2:
        return False
    previous = list(range(len(right) + 1))
    for left_index, left_char in enumerate(left, start=1):
        current = [left_index]
        for right_index, right_char in enumerate(right, start=1):
            current.append(min(
                current[-1] + 1,
                previous[right_index] + 1,
                previous[right_index - 1] + (left_char != right_char),
            ))
        if min(current) > 2:
            return False
        previous = current
    return previous[-1] <= 2


def _looks_like_brand(domain_label: str) -> bool:
    labels = [part for part in domain_label.split("-") if part]
    for label in labels:
        if label in _BRANDS:
            continue
        if any(_edit_distance_at_most_two(label, brand) for brand in _BRANDS):
            return True
    return False


def _brand_in_untrusted_location(
    hostname: str, registered_domain: str
) -> bool:
    if not registered_domain:
        return False
    extracted = _TLD_EXTRACT(hostname)
    subdomain_labels = [
        label for label in extracted.subdomain.lower().split(".") if label
    ]
    for brand, real_domains in _BRAND_DOMAINS.items():
        if registered_domain in real_domains:
            continue
        if any(brand in label for label in subdomain_labels):
            return True
    return False


def analyze_url(url: str) -> list[dict[str, str]]:
    """Return rule findings for a URL, each with a rule, severity, and message."""
    parsed = _parse_url(url)
    hostname, registered_domain = _host_and_registered_domain(url)
    findings: list[dict[str, str]] = []

    def add(rule: str, severity: str, message: str) -> None:
        findings.append({"rule": rule, "severity": severity, "message": message})

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        add("ip_host", "high", "The URL uses an IP address instead of a domain name.")

    if "xn--" in hostname:
        add("punycode", "high", "The hostname contains an internationalized punycode label.")
    if "@" in parsed.netloc:
        add("at_symbol", "high", "The URL contains user information before the host.")
    if any(
        hostname == shortener or hostname.endswith("." + shortener)
        for shortener in _SHORTENERS
    ):
        add("shortener", "medium", "The URL uses a known link-shortening service.")

    extracted = _TLD_EXTRACT(hostname)
    subdomain_levels = len([part for part in extracted.subdomain.split(".") if part])
    if subdomain_levels > 3:
        add("many_subdomains", "medium", "The hostname has more than three subdomain levels.")

    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is not None and port not in (80, 443):
        add("nonstandard_port", "medium", "The URL uses a nonstandard port.")

    domain_label = extracted.domain.lower()
    if domain_label and _looks_like_brand(domain_label):
        add("lookalike_domain", "high", "The registered domain resembles a known brand.")

    if _brand_in_untrusted_location(hostname, registered_domain):
        add(
            "brand_in_subdomain",
            "medium",
            "A brand name appears in a subdomain outside its registered domain.",
        )

    host_lower = hostname.lower()
    keyword_count = sum(keyword in host_lower for keyword in _SUSPICIOUS_KEYWORDS)
    if keyword_count >= 2 and host_lower.count("-") >= 2:
        add(
            "suspicious_keywords_with_hyphens",
            "high",
            "The hostname combines multiple sensitive keywords and hyphens.",
        )

    return findings


@lru_cache(maxsize=1)
def _reputation_domains() -> frozenset[str]:
    return frozenset(
        line.strip().lower()
        for line in _REPUTATION_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip()
    )


def is_reputable(url: str) -> bool:
    """Return whether the URL's exact registered domain is in the local list."""
    hostname, registered_domain = _host_and_registered_domain(url)
    if hostname == "sites.google.com" or hostname.endswith(".sites.google.com"):
        return False
    if registered_domain in _SHARED_HOSTING_DOMAINS:
        return False
    return registered_domain in _reputation_domains()
