from __future__ import annotations

from sklearn.feature_extraction.text import TfidfVectorizer

from app.email_vocab import get_feature_names


def test_get_feature_names_caches_array(monkeypatch) -> None:
    vectorizer = TfidfVectorizer().fit(["alpha beta"])
    get_names = vectorizer.get_feature_names_out
    calls = 0

    def count_get_feature_names_out():
        nonlocal calls
        calls += 1
        return get_names()

    monkeypatch.setattr(
        vectorizer,
        "get_feature_names_out",
        count_get_feature_names_out,
    )

    first = get_feature_names(vectorizer)
    second = get_feature_names(vectorizer)

    assert first is second
    assert calls == 1
