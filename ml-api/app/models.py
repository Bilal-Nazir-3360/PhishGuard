"""Train, calibrate, evaluate, and cache the URL and email classifiers."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, List, Tuple
from urllib.parse import urlsplit

import joblib
import numpy as np
import tldextract
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import Pipeline

from .data_loader import try_load_emails_csv, try_load_urls_csv
from .datasets import load_email_dataset, load_url_dataset
from .email_features import clean_email_text
from .url_features import InvalidURLError, URL_FEATURE_NAMES, extract_features


MODEL_DIR = Path(__file__).resolve().parent.parent / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

URL_MODEL_PATH = MODEL_DIR / "url_model.joblib"
EMAIL_MODEL_PATH = MODEL_DIR / "email_model.joblib"
METRICS_PATH = MODEL_DIR / "metrics.json"

METRICS_NOTES = (
    "Email labels include spam and fraud; safe emails come mostly from mailing "
    "lists and business email; email metrics come from a random split of one "
    "combined dataset (same-source), so they are not a cross-dataset result."
)
RANDOM_STATE = 42
N_JOBS = -1
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())


@dataclass
class TrainReport:
    name: str
    accuracy: float
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    roc_auc: float
    confusion_matrix: List[List[int]]
    n_train: int
    n_test: int

    def as_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["train_size"] = self.n_train
        result["test_size"] = self.n_test
        return result


def load_metrics() -> dict[str, Any]:
    if METRICS_PATH.exists():
        metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
        if not isinstance(metrics, dict):
            raise ValueError(f"{METRICS_PATH} must contain a JSON object")
    else:
        metrics = {}
    metrics.setdefault("url", None)
    metrics.setdefault("email", None)
    metrics["notes"] = METRICS_NOTES
    return metrics


def _save_report(key: str, report: TrainReport, model_path: Path) -> None:
    metrics = load_metrics()
    metrics[key] = report.as_dict()
    metrics[key]["model_size_mb"] = round(
        model_path.stat().st_size / (1024 * 1024), 2
    )
    temporary_path = METRICS_PATH.with_suffix(".json.tmp")
    temporary_path.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    temporary_path.replace(METRICS_PATH)


def _registered_domain(url: str) -> str:
    candidate = url.strip()
    if not candidate.lower().startswith(("http://", "https://")):
        candidate = "http://" + candidate
    try:
        host = urlsplit(candidate).hostname
    except ValueError:
        host = None
    host = (host or candidate).lower().rstrip(".")
    extracted = _TLD_EXTRACT(host)
    registered_domain = ".".join(
        part for part in (extracted.domain, extracted.suffix) if part
    )
    return registered_domain or host


def _url_train_test_split(
    urls: List[str], features: np.ndarray, labels: np.ndarray
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    groups = np.array([_registered_domain(url) for url in urls], dtype=object)
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=RANDOM_STATE)
    train_indices, test_indices = next(splitter.split(features, labels, groups=groups))
    if set(groups[train_indices]).intersection(groups[test_indices]):
        raise RuntimeError("Registered domains leaked between URL train and test sets")
    return (
        features[train_indices],
        features[test_indices],
        labels[train_indices],
        labels[test_indices],
    )


def _make_report(
    name: str,
    model: CalibratedClassifierCV | Pipeline,
    X_test: Any,
    y_test: np.ndarray,
    n_train: int,
) -> TrainReport:
    predictions = model.predict(X_test)
    phishing_index = list(model.classes_).index(1)
    probabilities = model.predict_proba(X_test)[:, phishing_index]
    matrix = confusion_matrix(y_test, predictions, labels=[0, 1])
    true_negative, false_positive = matrix[0]
    false_positive_rate = (
        float(false_positive / (false_positive + true_negative))
        if false_positive + true_negative
        else 0.0
    )
    return TrainReport(
        name=name,
        accuracy=float(accuracy_score(y_test, predictions)),
        precision=float(precision_score(y_test, predictions, zero_division=0)),
        recall=float(recall_score(y_test, predictions, zero_division=0)),
        f1=float(f1_score(y_test, predictions, zero_division=0)),
        false_positive_rate=false_positive_rate,
        roc_auc=float(roc_auc_score(y_test, probabilities)),
        confusion_matrix=matrix.astype(int).tolist(),
        n_train=n_train,
        n_test=len(y_test),
    )


def _make_url_classifier() -> CalibratedClassifierCV:
    return CalibratedClassifierCV(
        estimator=RandomForestClassifier(
            n_estimators=150,
            max_depth=None,
            min_samples_leaf=3,
            n_jobs=N_JOBS,
            random_state=RANDOM_STATE,
            class_weight="balanced",
        ),
        method="sigmoid",
        cv=5,
        ensemble=False,
        n_jobs=N_JOBS,
    )


def _set_url_prediction_jobs(model: CalibratedClassifierCV) -> None:
    for calibrated_classifier in model.calibrated_classifiers_:
        calibrated_classifier.estimator.set_params(n_jobs=1)


def train_url_model() -> Tuple[CalibratedClassifierCV, TrainReport]:
    csv = try_load_urls_csv()
    if csv is not None:
        urls, labels = csv
    else:
        urls, labels = load_url_dataset()

    valid_urls = []
    valid_labels = []
    valid_features = []
    skipped = 0
    for url, label in zip(urls, labels):
        try:
            features = extract_features(url)
        except InvalidURLError:
            skipped += 1
            continue
        valid_urls.append(url)
        valid_labels.append(label)
        valid_features.append(features)

    print(f"Skipped {skipped} invalid URL(s) during training.")
    urls = valid_urls
    features = np.asarray(valid_features, dtype=float)
    y = np.asarray(valid_labels, dtype=int)
    X_train, X_test, y_train, y_test = _url_train_test_split(urls, features, y)
    if len(np.unique(y_train)) != 2 or len(np.unique(y_test)) != 2:
        raise ValueError("Grouped URL split must contain both classes in train and test")

    classifier = _make_url_classifier()
    classifier.fit(X_train, y_train)
    _set_url_prediction_jobs(classifier)
    report = _make_report("url_rf", classifier, X_test, y_test, len(y_train))
    joblib.dump(
        {"model": classifier, "feature_names": list(URL_FEATURE_NAMES)},
        URL_MODEL_PATH,
    )
    _save_report("url", report, URL_MODEL_PATH)
    return classifier, report


def train_email_model() -> Tuple[Pipeline, TrainReport]:
    csv = try_load_emails_csv()
    if csv is not None:
        texts, labels = csv
    else:
        texts, labels = load_email_dataset()

    cleaned_texts = [clean_email_text(text) for text in texts]
    nonempty = [bool(text) for text in cleaned_texts]
    texts = [text for text, keep in zip(cleaned_texts, nonempty) if keep]
    y = np.asarray(labels, dtype=int)[nonempty]
    if len(np.unique(y)) != 2:
        raise ValueError("Email data must contain both classes after cleaning")

    X_train, X_test, y_train, y_test = train_test_split(
        texts,
        y,
        test_size=0.2,
        random_state=RANDOM_STATE,
        stratify=y,
    )
    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        min_df=1,
        max_df=1.0,
        sublinear_tf=True,
        strip_accents="unicode",
        lowercase=False,
    )
    X_train_tfidf = vectorizer.fit_transform(X_train)
    X_test_tfidf = vectorizer.transform(X_test)
    vectorizer.stop_words_ = None

    classifier = CalibratedClassifierCV(
        estimator=LogisticRegression(
            max_iter=2000,
            class_weight="balanced",
            C=2.0,
            solver="liblinear",
            n_jobs=N_JOBS,
        ),
        method="sigmoid",
        cv=5,
        ensemble=False,
        n_jobs=N_JOBS,
    )
    classifier.fit(X_train_tfidf, y_train)
    report = _make_report("email_lr", classifier, X_test_tfidf, y_test, len(y_train))
    pipeline = Pipeline([
        ("tfidf", vectorizer),
        ("clf", classifier),
    ])
    joblib.dump(pipeline, EMAIL_MODEL_PATH)
    _save_report("email", report, EMAIL_MODEL_PATH)
    return pipeline, report


def _saved_report_exists(key: str) -> bool:
    report = load_metrics().get(key)
    return isinstance(report, dict) and "roc_auc" in report


def load_or_train_url_model() -> Tuple[CalibratedClassifierCV, dict[str, Any] | None]:
    if URL_MODEL_PATH.exists() and os.environ.get("FORCE_RETRAIN") != "1":
        metrics = load_metrics()
        report = metrics.get("url")
        if isinstance(report, dict) and "model_size_mb" in report:
            bundle = joblib.load(URL_MODEL_PATH)
            model = bundle.get("model") if isinstance(bundle, dict) else None
            if (
                isinstance(model, CalibratedClassifierCV)
                and len(getattr(model, "calibrated_classifiers_", [])) == 1
                and _saved_report_exists("url")
            ):
                _set_url_prediction_jobs(model)
                return model, report
    return train_url_model()


def load_or_train_email_model() -> Tuple[Pipeline, dict[str, Any] | None]:
    if EMAIL_MODEL_PATH.exists() and os.environ.get("FORCE_RETRAIN") != "1":
        metrics = load_metrics()
        report = metrics.get("email")
        if isinstance(report, dict) and "model_size_mb" in report:
            model = joblib.load(EMAIL_MODEL_PATH)
            if (
                isinstance(model, Pipeline)
                and "tfidf" in model.named_steps
                and "clf" in model.named_steps
                and isinstance(
                    model.named_steps["clf"], CalibratedClassifierCV
                )
                and len(
                    getattr(
                        model.named_steps["clf"],
                        "calibrated_classifiers_",
                        [],
                    )
                ) == 1
                and _saved_report_exists("email")
            ):
                return model, report
    return train_email_model()


def print_metrics_table(metrics: dict[str, Any]) -> None:
    columns = (
        f"{'Model':<10} {'Accuracy':>9} {'Precision':>10} {'Recall':>9} "
        f"{'F1':>8} {'FPR':>8} {'ROC-AUC':>9} {'Train':>8} {'Test':>8}  Confusion"
    )
    print("\n" + columns)
    print("-" * len(columns))
    for key in ("url", "email"):
        report = metrics.get(key)
        if not report:
            continue
        print(
            f"{key:<10} {report['accuracy']:>9.4f} {report['precision']:>10.4f} "
            f"{report['recall']:>9.4f} {report['f1']:>8.4f} "
            f"{report['false_positive_rate']:>8.4f} {report['roc_auc']:>9.4f} "
            f"{report['train_size']:>8,} {report['test_size']:>8,}  "
            f"{report['confusion_matrix']}"
        )
