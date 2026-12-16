"""Clean and balance the raw URL and email datasets for model training."""

from __future__ import annotations

from pathlib import Path
import re
from urllib.parse import urlsplit

import numpy as np
import pandas as pd
import tldextract


ML_API_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = ML_API_DIR / "data"
RAW_DIR = DATA_DIR / "raw"
URL_INPUT = RAW_DIR / "phishing_site_urls.csv"
TRANCO_INPUT = RAW_DIR / "top-1m.csv"
EMAIL_INPUT = RAW_DIR / "phishing_email.csv"
URL_OUTPUT = DATA_DIR / "urls.csv"
EMAIL_OUTPUT = DATA_DIR / "emails.csv"

URL_LIMIT_PER_CLASS = 60_000
URL_ROWS_PER_SAFE_SOURCE = 30_000
EMAIL_LIMIT_PER_CLASS = 30_000
RANDOM_STATE = 42
CLASS_LABELS = (0, 1)
TRANCO_PATHS = ("/", "/login", "/about", "/products/item123", "/search?q=test", "/en/home")
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())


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


def _read_tranco_domains() -> list[str]:
    raw = pd.read_csv(
        TRANCO_INPUT,
        header=None,
        names=["rank", "domain"],
        usecols=["domain"],
        nrows=100_000,
        dtype={"domain": "string"},
    )
    domains = raw["domain"].str.strip().str.lower()
    domains = domains[domains.notna() & domains.ne("")]
    if len(domains) < URL_ROWS_PER_SAFE_SOURCE:
        raise ValueError(
            f"{TRANCO_INPUT} must contain at least "
            f"{URL_ROWS_PER_SAFE_SOURCE:,} non-empty domains in its first 100,000 rows"
        )
    return domains.tolist()


def _generate_tranco_urls(domains: list[str]) -> pd.DataFrame:
    rng = np.random.RandomState(RANDOM_STATE)
    records = []
    for domain in domains:
        for is_homepage in (True, False):
            use_www = bool(rng.randint(0, 2))
            path = "" if is_homepage else str(rng.choice(TRANCO_PATHS))
            records.append((domain, use_www, path))

    scheme_count = len(records)
    https_count = int(scheme_count * 0.8)
    schemes = np.array(["https"] * https_count + ["http"] * (scheme_count - https_count))
    rng.shuffle(schemes)
    urls = [
        f"{scheme}://{'www.' if use_www else ''}{domain}{path}"
        for scheme, (domain, use_www, path) in zip(schemes, records)
    ]
    return pd.DataFrame({"url": urls, "label": 0})


def _rewrite_phishing_schemes_to_https(frame: pd.DataFrame) -> pd.DataFrame:
    phishing = frame.copy().reset_index(drop=True)
    rng = np.random.RandomState(RANDOM_STATE)
    selected = rng.choice(
        len(phishing),
        size=len(phishing) // 2,
        replace=False,
    )
    for index in selected:
        phishing.at[index, "url"] = re.sub(
            r"^https?://",
            "https://",
            phishing.at[index, "url"],
            count=1,
            flags=re.IGNORECASE,
        )
    return phishing


def _build_urls(original: pd.DataFrame, tranco: pd.DataFrame) -> tuple[pd.DataFrame, int, int]:
    original_safe = original[original["label"] == 0]
    original_phishing = original[original["label"] == 1]
    tranco = tranco[~tranco["url"].isin(original_safe["url"])].drop_duplicates("url")

    if len(original_safe) < URL_ROWS_PER_SAFE_SOURCE:
        raise ValueError(
            f"Need {URL_ROWS_PER_SAFE_SOURCE:,} original safe URLs; found {len(original_safe):,}"
        )
    if len(tranco) < URL_ROWS_PER_SAFE_SOURCE:
        raise ValueError(
            f"Need {URL_ROWS_PER_SAFE_SOURCE:,} distinct Tranco URLs; found {len(tranco):,}"
        )
    if len(original_phishing) < URL_LIMIT_PER_CLASS:
        raise ValueError(
            f"Need {URL_LIMIT_PER_CLASS:,} phishing URLs; found {len(original_phishing):,}"
        )

    original_sample = original_safe.sample(
        n=URL_ROWS_PER_SAFE_SOURCE, random_state=RANDOM_STATE
    )
    tranco_sample = tranco.sample(
        n=URL_ROWS_PER_SAFE_SOURCE, random_state=RANDOM_STATE
    )
    phishing_sample = original_phishing.sample(
        n=URL_LIMIT_PER_CLASS, random_state=RANDOM_STATE
    )
    phishing_sample = _rewrite_phishing_schemes_to_https(phishing_sample)
    balanced = pd.concat(
        [original_sample, tranco_sample, phishing_sample],
        ignore_index=True,
    ).sample(frac=1, random_state=RANDOM_STATE).reset_index(drop=True)
    return balanced, len(tranco_sample), len(original_sample)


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


def _print_url_quality_report(frame: pd.DataFrame) -> None:
    print("\nURL quality report (bare homepage means no path):")
    for label, name in ((0, "safe"), (1, "phishing")):
        urls = frame.loc[frame["label"] == label, "url"]
        https = urls.str.lower().str.startswith("https://")
        country_tld = []
        bare_homepage = []
        pk_urls = 0
        for url in urls:
            try:
                parsed = urlsplit(url)
                host = parsed.hostname or ""
            except ValueError:
                host = ""
                parsed = None
            suffix = _TLD_EXTRACT(host).suffix if host else ""
            tld = suffix.rsplit(".", 1)[-1]
            country_tld.append(len(tld) == 2 and tld.isalpha())
            bare_homepage.append(parsed is not None and parsed.path == "")
            pk_urls += int(host.lower().endswith(".pk"))

        print(
            f"  {name}: HTTPS={https.mean():.2%}, "
            f"2-letter country TLD={sum(country_tld) / len(urls):.2%}, "
            f"bare homepage={sum(bare_homepage) / len(urls):.2%}, "
            f".pk URLs={pk_urls:,}"
        )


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
    tranco_urls = _generate_tranco_urls(_read_tranco_domains())
    emails, email_counts_before = _read_emails()

    _print_counts("URLs before cleaning", url_counts_before)
    _print_counts("URLs after cleaning, before balancing", _class_counts(urls))
    _print_counts("Emails before cleaning", email_counts_before)
    _print_counts("Emails after cleaning, before balancing", _class_counts(emails))

    for name, frame in (("URL", urls), ("Email", emails)):
        if any(_class_counts(frame).loc[label] == 0 for label in CLASS_LABELS):
            raise ValueError(f"{name} dataset must contain both classes after cleaning")

    balanced_urls, tranco_safe_count, original_safe_count = _build_urls(urls, tranco_urls)
    balanced_emails = _balance(emails, EMAIL_LIMIT_PER_CLASS)
    balanced_urls.to_csv(URL_OUTPUT, index=False, columns=["url", "label"])
    balanced_emails.to_csv(EMAIL_OUTPUT, index=False, columns=["text", "label"])

    print()
    _print_counts("URLs written", _class_counts(balanced_urls))
    _print_counts("Emails written", _class_counts(balanced_emails))
    print(
        "Safe URL sources: "
        f"Tranco-generated={tranco_safe_count:,}, original safe={original_safe_count:,}"
    )
    _print_url_path_share(balanced_urls)
    _print_url_quality_report(balanced_urls)

    print("\nAverage email text length in output:")
    for label, name in ((0, "legitimate"), (1, "phishing")):
        texts = balanced_emails.loc[balanced_emails["label"] == label, "text"]
        print(f"  {name}: {texts.str.len().mean():.1f} characters")

    _print_samples("URL", balanced_urls, "url")
    _print_samples("email", balanced_emails, "text")
    print(f"\nWrote {URL_OUTPUT} and {EMAIL_OUTPUT}")


if __name__ == "__main__":
    main()
