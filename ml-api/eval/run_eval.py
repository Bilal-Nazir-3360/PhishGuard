"""Run the hand-written evaluation set against the saved models."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import joblib

EVAL_DIR = Path(__file__).resolve().parent
ROOT_DIR = EVAL_DIR.parent
sys.path.insert(0, str(ROOT_DIR))

from app.predictors import predict_email, predict_url
from app.url_features import URL_FEATURE_NAMES


DATA_PATH = EVAL_DIR / "eval_set.jsonl"
RESULTS_PATH = EVAL_DIR / "results_baseline.json"
SET_DISTRIBUTIONS = {
    "eval_set.jsonl": Counter({
        ("email", "en", 1): 15,
        ("email", "en", 0): 15,
        ("sms", "roman_urdu", 1): 10,
        ("sms", "roman_urdu", 0): 10,
        ("url", "en", 1): 5,
        ("url", "en", 0): 5,
    }),
    "dev_set.jsonl": Counter({
        ("email", "en", 1): 10,
        ("email", "en", 0): 10,
        ("sms", "roman_urdu", 1): 10,
        ("sms", "roman_urdu", 0): 10,
    }),
}
URL_MODEL_PATH = ROOT_DIR / "models" / "url_model.joblib"
EMAIL_MODEL_PATH = ROOT_DIR / "models" / "email_model.joblib"


def load_eval_items(set_name: str = "eval_set.jsonl") -> list[dict[str, Any]]:
    if set_name not in SET_DISTRIBUTIONS:
        raise ValueError(f"Unsupported evaluation set: {set_name}")
    data_path = EVAL_DIR / set_name
    items = [
        json.loads(line)
        for line in data_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    expected_distribution = SET_DISTRIBUTIONS[set_name]
    expected_count = sum(expected_distribution.values())
    if len(items) != expected_count:
        raise ValueError(f"Expected {expected_count} items in {set_name}, found {len(items)}")
    if len({item.get("id") for item in items}) != len(items):
        raise ValueError(f"Evaluation item IDs in {set_name} must be unique")

    required = {"id", "kind", "lang", "text", "label", "category"}
    for line_number, item in enumerate(items, start=1):
        if set(item) != required:
            raise ValueError(f"Unexpected fields in {set_name} on line {line_number}")
        if item["kind"] not in {"email", "sms", "url"}:
            raise ValueError(f"Invalid kind in {set_name} on line {line_number}: {item['kind']}")
        if item["lang"] not in {"en", "roman_urdu"}:
            raise ValueError(f"Invalid language in {set_name} on line {line_number}: {item['lang']}")
        if item["label"] not in {0, 1}:
            raise ValueError(f"Invalid label in {set_name} on line {line_number}: {item['label']}")
    actual_distribution = Counter((item["kind"], item["lang"], item["label"]) for item in items)
    if actual_distribution != expected_distribution:
        raise ValueError(f"Unexpected distribution in {set_name}: {dict(actual_distribution)}")
    return items


def load_saved_models():
    missing = [path for path in (URL_MODEL_PATH, EMAIL_MODEL_PATH) if not path.is_file()]
    if missing:
        names = ", ".join(str(path.relative_to(ROOT_DIR)) for path in missing)
        raise FileNotFoundError(f"Saved model artifact(s) not found: {names}")

    url_bundle = joblib.load(URL_MODEL_PATH)
    if isinstance(url_bundle, dict):
        url_model = url_bundle.get("model")
        if url_bundle.get("feature_names") != list(URL_FEATURE_NAMES):
            raise ValueError("Saved URL model feature names do not match the predictor")
    else:
        url_model = url_bundle
    email_model = joblib.load(EMAIL_MODEL_PATH)
    if url_model is None:
        raise ValueError("Saved URL model artifact does not contain a model")
    return email_model, url_model


def label_name(label: int) -> str:
    return "phishing" if label else "safe"


def calculate_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(record["expected"] == 1 and record["predicted"] == 1 for record in records)
    tn = sum(record["expected"] == 0 and record["predicted"] == 0 for record in records)
    fp = sum(record["expected"] == 0 and record["predicted"] == 1 for record in records)
    fn = sum(record["expected"] == 1 and record["predicted"] == 0 for record in records)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "count": len(records),
        "accuracy": (tp + tn) / len(records) if records else 0.0,
        "precision": precision,
        "recall": recall,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "confusion_matrix": {"true_negative": tn, "false_positive": fp, "false_negative": fn, "true_positive": tp},
    }


def evaluate(
    items: list[dict[str, Any]],
    email_model,
    url_model,
    set_name: str = "eval_set.jsonl",
) -> dict[str, Any]:
    records = []
    for item in items:
        if item["kind"] == "url":
            prediction = predict_url(item["text"], url_model)
        else:
            prediction = predict_email(item["text"], email_model, url_model)

        predicted = int(prediction.label in {"phishing", "suspicious"})
        score = getattr(prediction, "probability_phishing", None)
        if score is None:
            score = prediction.details.get("risk_score")
        records.append({
            "id": item["id"],
            "kind": item["kind"],
            "lang": item["lang"],
            "text": item["text"],
            "expected": item["label"],
            "predicted": predicted,
            "predicted_label": prediction.label,
            "score": float(score) if score is not None else None,
            "correct": item["label"] == predicted,
            "needs_review": bool(prediction.details.get("needs_review", False)),
        })

    by_kind = {
        key: calculate_review_metrics(
            [record for record in records if record["kind"] == key]
        )
        for key in ("email", "sms", "url")
    }
    by_lang = {
        key: calculate_review_metrics(
            [record for record in records if record["lang"] == key]
        )
        for key in ("en", "roman_urdu")
    }
    misclassified = [
        {
            "id": record["id"],
            "text_preview": " ".join(record["text"].split())[:80],
            "expected_label": label_name(record["expected"]),
            "predicted_label": record["predicted_label"],
            "score": record["score"],
        }
        for record in records
        if not record["correct"]
    ]
    return {
        "evaluation_set": set_name,
        "item_count": len(records),
        "label_mapping": {"safe": 0, "phishing": 1, "suspicious_prediction": 1},
        "overall": calculate_metrics(records),
        "by_kind": by_kind,
        "by_lang": by_lang,
        "misclassified": misclassified,
    }


def print_metrics(title: str, metrics: dict[str, Any]) -> None:
    print(
        f"{title:<12} n={metrics['count']:>2}  "
        f"accuracy={metrics['accuracy']:.3f}  "
        f"precision={metrics['precision']:.3f}  "
        f"recall={metrics['recall']:.3f}  "
        f"F1={metrics['f1']:.3f}  "
        f"FPR={metrics['false_positive_rate']:.3f}"
    )


def calculate_review_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    metrics = calculate_metrics(records)
    not_reviewed = [
        record for record in records if not record["needs_review"]
    ]
    metrics["abstain_rate"] = (
        sum(record["needs_review"] for record in records) / len(records)
        if records
        else 0.0
    )
    metrics["without_review"] = calculate_metrics(not_reviewed)
    return metrics


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Evaluate saved phishing models against a JSONL set.")
    parser.add_argument(
        "--set",
        dest="set_name",
        choices=tuple(SET_DISTRIBUTIONS),
        default="eval_set.jsonl",
        help="Evaluation set to run (default: eval_set.jsonl)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        help="Results JSON path (default: baseline path for eval, results_dev.json for dev)",
    )
    args = parser.parse_args(argv)

    items = load_eval_items(args.set_name)
    email_model, url_model = load_saved_models()
    results = evaluate(items, email_model, url_model, args.set_name)
    if args.out:
        results_path = args.out if args.out.is_absolute() else ROOT_DIR / args.out
    elif args.set_name == "eval_set.jsonl":
        results_path = RESULTS_PATH
    else:
        results_path = EVAL_DIR / "results_dev.json"
    results_path.parent.mkdir(parents=True, exist_ok=True)
    results_path.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"Evaluation set: {results['evaluation_set']} ({results['item_count']} items)")
    print("Scores are phishing probabilities in percent; suspicious predictions count as phishing.")
    print_metrics("Overall", results["overall"])
    print("\nBy kind:")
    for kind, metrics in results["by_kind"].items():
        print_metrics(kind, metrics)
        print(
            f"  abstain_rate={metrics['abstain_rate']:.3f} "
            "(needs_review=true)"
        )
        print_metrics("No review", metrics["without_review"])
    print("\nBy language:")
    for lang, metrics in results["by_lang"].items():
        print_metrics(lang, metrics)
        print(
            f"  abstain_rate={metrics['abstain_rate']:.3f} "
            "(needs_review=true)"
        )
        print_metrics("No review", metrics["without_review"])
    print(f"\nMisclassified items ({len(results['misclassified'])}):")
    for item in results["misclassified"]:
        print(
            f"- {item['id']}: expected={item['expected_label']}, "
            f"predicted={item['predicted_label']}, score={item['score']:.2f}%"
        )
        print(f"  {item['text_preview']}")
    try:
        relative_output = results_path.relative_to(ROOT_DIR)
    except ValueError:
        relative_output = results_path
    print(f"\nSaved results to {relative_output}")


if __name__ == "__main__":
    main()
