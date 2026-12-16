"""Email preprocessing and suspicious-word extraction."""

from __future__ import annotations

import re
import unicodedata
from typing import List, Set, Tuple

from bs4 import BeautifulSoup


SUSPICIOUS_EMAIL_KEYWORDS: Tuple[str, ...] = (
    "urgent", "immediately", "verify", "verification", "account", "password",
    "click here", "click below", "login", "sign in", "signin", "suspend",
    "suspended", "locked", "unlock", "update", "confirm", "credentials",
    "bank", "credit card", "cvv", "pin", "social security", "ssn",
    "tax refund", "irs", "winner", "congratulations", "prize", "gift card",
    "free", "bitcoin", "crypto", "wallet", "invoice", "overdue",
    "payment", "billing", "shipment", "package", "delivery", "customs",
    "authenticate", "security alert", "unusual activity", "quarantine",
    "mailbox full", "reset password", "expire", "expires", "final notice",
    "wire transfer", "beneficiary", "limited time", "action required",
)


_WS_RE = re.compile(r"\s+")
_DATE_TIME_RE = re.compile(
    r"\b(?:mon|tue|wed|thu|fri|sat|sun)\.?,?\s+\d{1,2}\s+"
    r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\.?,?\s+"
    r"\d{4}\s+\d{2}:?\d{2}:?\d{2}\s+[+-]?\d{4}\b",
    re.IGNORECASE,
)


def clean_email_text(text: str) -> str:
    """Normalize email text identically for training, prediction, and spans."""
    if not text:
        return ""
    if "<" in text and ">" in text:
        text = BeautifulSoup(text, "lxml").get_text(separator=" ")
    text = _DATE_TIME_RE.sub(" ", text).lower()
    text = "".join(
        " " if unicodedata.category(character).startswith("P") else character
        for character in text
    )
    return _WS_RE.sub(" ", text).strip()


def find_suspicious_phrases(text: str) -> List[str]:
    """Return a de-duplicated list of suspicious keyword/phrase matches."""
    if not text:
        return []
    low = text.lower()
    seen: Set[str] = set()
    matches: List[str] = []
    for kw in SUSPICIOUS_EMAIL_KEYWORDS:
        if kw in low and kw not in seen:
            seen.add(kw)
            matches.append(kw)
    return matches


def locate_phrase_spans(text: str, phrases: List[str]) -> List[dict]:
    """For highlighting in the frontend, return char spans for each phrase.

    Returns a list of {phrase, start, end} dicts, sorted by start index and
    non-overlapping (first match wins).
    """
    spans: List[dict] = []
    low = text.lower()
    taken = [False] * len(text)
    phrases_sorted = sorted(phrases, key=len, reverse=True)
    for phrase in phrases_sorted:
        if not phrase:
            continue
        p_low = phrase.lower()
        start = 0
        while True:
            idx = low.find(p_low, start)
            if idx == -1:
                break
            end = idx + len(p_low)
            if not any(taken[idx:end]):
                spans.append({"phrase": text[idx:end], "start": idx, "end": end})
                for i in range(idx, end):
                    taken[i] = True
            start = end
    spans.sort(key=lambda s: s["start"])
    return spans
