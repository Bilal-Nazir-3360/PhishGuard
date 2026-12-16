"""Clean and balance the raw URL and email datasets for model training."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd


ML_API_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = ML_API_DIR / "data"
RAW_DIR = DATA_DIR / "raw"
URL_INPUT = RAW_DIR / "phishing_site_urls.csv"
EMAIL_INPUT = RAW_DIR / "phishing_email.csv"
URL_OUTPUT = DATA_DIR / "urls.csv"
EMAIL_OUTPUT = DATA_DIR / "emails.csv"

URL_LIMIT_PER_CLASS = 50_000
EMAIL_LIMIT_PER_CLASS = 30_000
RANDOM_STATE = 42
CLASS_LABELS = (0, 1)


def _validate_labels(labels: pd.Series, mapping: dict[str, int], name: str) -> pd.Series:
    normalized = labels.astype("string").str.strip().str.lower()
    mapped = normalized.map(mapping)
    if mapped.isna().any():
        invalid = sorted(normalized[mapped.isna()].dropna().unique().tolist())
        raise ValueError(f"{name} contains missing or unsupported labels: {invalid}")
    return mapped.astype("int64")


def _class_counts(frame: pd.DataFrame) -> pd.Series:
    return frame["label"].value_counts().reindex(CLASS_LABELS, fill_value=0)


def _balance(frame: pd.DataFrame, limit: int) -> pd.DataFrame:
    samples = []
    for label in CLASS_LABELS:
        group = frame[frame["label"] == label]
        if len(group) > limit:
            group = group.sample(n=limit, random_state=RANDOM_STATE)
        samples.append(group)
    return (
        pd.concat(samples, ignore_index=True)
        .sample(frac=1, random_state=RANDOM_STATE)
        .reset_index(drop=True)
    )


def _read_urls() -> tuple[pd.DataFrame, pd.Series]:
    raw = pd.read_csv(URL_INPUT, usecols=["URL", "Label"], dtype="string")
    labels = _validate_labels(raw["Label"], {"good": 0, "bad": 1}, "URL dataset")
    before_cleaning = _class_counts(pd.DataFrame({"label": labels}))

    urls = raw["URL"].str.strip()
    valid = urls.notna() & urls.ne("")
    urls = urls[valid]
    labels = labels[valid]

    has_http_scheme = urls.str.match(r"^https?://", case=False, na=False)
    urls = urls.where(has_http_scheme, "http://" + urls)
    cleaned = pd.DataFrame({"url": urls, "label": labels})
    cleaned = cleaned.drop_duplicates(subset=["url"]).reset_index(drop=True)
    return cleaned, before_cleaning


def _read_emails() -> tuple[pd.DataFrame, pd.Series]:
    raw = pd.read_csv(EMAIL_INPUT, usecols=["text_combined", "label"], dtype="string")
    labels = _validate_labels(raw["label"], {"0": 0, "1": 1}, "Email dataset")
    before_cleaning = _class_counts(pd.DataFrame({"label": labels}))

    texts = raw["text_combined"].str.strip()
    valid = texts.notna() & texts.ne("")
    cleaned = pd.DataFrame({"text": texts[valid], "label": labels[valid]})
    cleaned = cleaned[cleaned["text"].str.len() >= 20]
    cleaned = cleaned.drop_duplicates(subset=["text"]).reset_index(drop=True)
    return cleaned, before_cleaning


def _print_counts(name: str, counts: pd.Series) -> None:
    print(f"{name}: safe/legitimate={counts.loc[0]:,}, phishing={counts.loc[1]:,}")


def _url_has_path(value: str) -> bool:
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    return bool(parsed.netloc) and len(parsed.path) > 1


def _print_url_path_share(frame: pd.DataFrame) -> None:
    print("\nURL path share in output (path means a non-root path after the host):")
    for label, name in ((0, "safe"), (1, "phishing")):
        urls = frame.loc[frame["label"] == label, "url"]
        has_path = urls.map(_url_has_path)
        share = has_path.mean() if len(has_path) else 0.0
        print(f"  {name}: {share:.2%} ({int(has_path.sum()):,}/{len(urls):,})")


def _print_samples(name: str, frame: pd.DataFrame, text_column: str) -> None:
    print(f"\nThree random {name} output rows per class:")
    for label, class_name in ((0, "safe/legitimate"), (1, "phishing")):
        group = frame[frame["label"] == label]
        sample = group.sample(n=min(3, len(group)), random_state=RANDOM_STATE)
        print(f"\n  {class_name}:")
        if sample.empty:
            print("    (no rows)")
        else:
            print(sample[[text_column, "label"]].to_string(index=False))


def main() -> None:
    urls, url_counts_before = _read_urls()
    emails, email_counts_before = _read_emails()

    _print_counts("URLs before cleaning", url_counts_before)
    _print_counts("URLs after cleaning, before balancing", _class_counts(urls))
    _print_counts("Emails before cleaning", email_counts_before)
    _print_counts("Emails after cleaning, before balancing", _class_counts(emails))

    for name, frame in (("URL", urls), ("Email", emails)):
        if any(_class_counts(frame).loc[label] == 0 for label in CLASS_LABELS):
            raise ValueError(f"{name} dataset must contain both classes after cleaning")

    balanced_urls = _balance(urls, URL_LIMIT_PER_CLASS)
    balanced_emails = _balance(emails, EMAIL_LIMIT_PER_CLASS)
    balanced_urls.to_csv(URL_OUTPUT, index=False, columns=["url", "label"])
    balanced_emails.to_csv(EMAIL_OUTPUT, index=False, columns=["text", "label"])

    print()
    _print_counts("URLs written", _class_counts(balanced_urls))
    _print_counts("Emails written", _class_counts(balanced_emails))
    _print_url_path_share(balanced_urls)

    print("\nAverage email text length in output:")
    for label, name in ((0, "legitimate"), (1, "phishing")):
        texts = balanced_emails.loc[balanced_emails["label"] == label, "text"]
        print(f"  {name}: {texts.str.len().mean():.1f} characters")

    _print_samples("URL", balanced_urls, "url")
    _print_samples("email", balanced_emails, "text")
    print(f"\nWrote {URL_OUTPUT} and {EMAIL_OUTPUT}")


if __name__ == "__main__":
    main()
