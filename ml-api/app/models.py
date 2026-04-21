"""Train and load the URL and Email classifiers.

- URL classifier: RandomForest on engineered URL features.
- Email classifier: TF-IDF (word + char n-grams) -> Logistic Regression.

Models are cached to disk (`ml-api/models/*.joblib`) and re-trained only if
missing or if `FORCE_RETRAIN=1` is set in the environment.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import List, Tuple

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from .data_loader import try_load_emails_csv, try_load_urls_csv
from .datasets import load_email_dataset, load_url_dataset
from .url_features import URL_FEATURE_NAMES, extract_features


MODEL_DIR = Path(__file__).resolve().parent.parent / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

URL_MODEL_PATH = MODEL_DIR / "url_model.joblib"
EMAIL_MODEL_PATH = MODEL_DIR / "email_model.joblib"


@dataclass
class TrainReport:
    name: str
    accuracy: float
    precision: float
    recall: float
    f1: float
    n_train: int
    n_test: int


def _metrics_from_report(report: dict) -> Tuple[float, float, float, float]:
    accuracy = float(report.get("accuracy", 0.0))
    weighted = report.get("weighted avg", {})
    return (
        accuracy,
        float(weighted.get("precision", 0.0)),
        float(weighted.get("recall", 0.0)),
        float(weighted.get("f1-score", 0.0)),
    )


def train_url_model() -> Tuple[RandomForestClassifier, TrainReport]:
    csv = try_load_urls_csv()
    if csv is not None:
        urls, labels = csv
    else:
        urls, labels = load_url_dataset()

    X = np.array([extract_features(u) for u in urls], dtype=float)
    y = np.array(labels, dtype=int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    clf = RandomForestClassifier(
        n_estimators=300,
        max_depth=None,
        min_samples_leaf=1,
        n_jobs=-1,
        random_state=42,
        class_weight="balanced",
    )
    clf.fit(X_train, y_train)
    y_pred = clf.predict(X_test)
    report = classification_report(y_test, y_pred, output_dict=True, zero_division=0)
    acc, pr, rc, f1 = _metrics_from_report(report)

    joblib.dump(
        {"model": clf, "feature_names": list(URL_FEATURE_NAMES)},
        URL_MODEL_PATH,
    )
    return clf, TrainReport(
        name="url_rf",
        accuracy=acc,
        precision=pr,
        recall=rc,
        f1=f1,
        n_train=len(X_train),
        n_test=len(X_test),
    )


def train_email_model() -> Tuple[Pipeline, TrainReport]:
    csv = try_load_emails_csv()
    if csv is not None:
        texts, labels = csv
    else:
        texts, labels = load_email_dataset()

    y = np.array(labels, dtype=int)

    X_train, X_test, y_train, y_test = train_test_split(
        texts, y, test_size=0.2, random_state=42, stratify=y
    )
    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(
            ngram_range=(1, 2),
            min_df=1,
            max_df=1.0,
            sublinear_tf=True,
            strip_accents="unicode",
            lowercase=True,
        )),
        ("clf", LogisticRegression(
            max_iter=2000,
            class_weight="balanced",
            C=2.0,
            solver="liblinear",
        )),
    ])
    pipeline.fit(X_train, y_train)
    y_pred = pipeline.predict(X_test)
    report = classification_report(y_test, y_pred, output_dict=True, zero_division=0)
    acc, pr, rc, f1 = _metrics_from_report(report)

    joblib.dump(pipeline, EMAIL_MODEL_PATH)
    return pipeline, TrainReport(
        name="email_lr",
        accuracy=acc,
        precision=pr,
        recall=rc,
        f1=f1,
        n_train=len(X_train),
        n_test=len(X_test),
    )


def load_or_train_url_model() -> Tuple[RandomForestClassifier, TrainReport | None]:
    if URL_MODEL_PATH.exists() and os.environ.get("FORCE_RETRAIN") != "1":
        bundle = joblib.load(URL_MODEL_PATH)
        return bundle["model"], None
    return train_url_model()


def load_or_train_email_model() -> Tuple[Pipeline, TrainReport | None]:
    if EMAIL_MODEL_PATH.exists() and os.environ.get("FORCE_RETRAIN") != "1":
        return joblib.load(EMAIL_MODEL_PATH), None
    return train_email_model()
