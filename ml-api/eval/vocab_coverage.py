"""Measure overlap with the saved email model's TF-IDF vocabulary."""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

EVAL_DIR = Path(__file__).resolve().parent
ROOT_DIR = EVAL_DIR.parent
sys.path.insert(0, str(ROOT_DIR))

from app.email_features import clean_email_text
from app.email_vocab import load_email_vectorizer, text_vocab_coverage


SET_NAMES = ("eval_set.jsonl", "dev_set.jsonl")
EXPECTED_COUNTS = {"eval_set.jsonl": 60, "dev_set.jsonl": 40}


def load_items() -> list[dict[str, Any]]:
    items = []
    seen_ids = set()
    for set_name in SET_NAMES:
        path = EVAL_DIR / set_name
        set_items = [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        if len(set_items) != EXPECTED_COUNTS[set_name]:
            raise ValueError(f"Expected {EXPECTED_COUNTS[set_name]} items in {set_name}, found {len(set_items)}")
        for item in set_items:
            if item["id"] in seen_ids:
                raise ValueError(f"Duplicate item ID across sets: {item['id']}")
            seen_ids.add(item["id"])
            item["_set"] = set_name
        items.extend(set_items)
    return items


def load_vectorizer():
    return load_email_vectorizer()


def measure_coverage(items: list[dict[str, Any]], vectorizer) -> list[dict[str, Any]]:
    results = []
    for item in items:
        cleaned = clean_email_text(item["text"])
        coverage = text_vocab_coverage(cleaned, vectorizer)
        results.append({
            "set": item["_set"],
            "id": item["id"],
            "kind": item["kind"],
            "lang": item["lang"],
            "label": item["label"],
            "coverage": coverage,
        })
    return results


def label_name(label: int) -> str:
    return "phishing" if label else "safe"


def main() -> None:
    items = load_items()
    vectorizer = load_vectorizer()
    results = measure_coverage(items, vectorizer)
    groups = defaultdict(list)
    for result in results:
        key = (result["set"], result["kind"], result["lang"], result["label"])
        groups[key].append(result["coverage"])

    print("Vocab coverage: cleaned-text word tokens found in the saved email TF-IDF vocabulary.")
    print("URLs are tokenized with the same saved email vectorizer; empty token lists have 0.000 coverage.")
    print("\nBy set, kind, language, and label:")
    for key in sorted(groups):
        values = groups[key]
        print(
            f"{key[0]:<14} kind={key[1]:<5} lang={key[2]:<10} label={label_name(key[3]):<8} "
            f"n={len(values):>2} mean={sum(values) / len(values):.3f} "
            f"min={min(values):.3f} max={max(values):.3f}"
        )

    ordered = sorted(results, key=lambda result: (result["coverage"], result["set"], result["id"]))
    print("\n10 lowest coverage items:")
    for result in ordered[:10]:
        print(
            f"- {result['set']} {result['id']}: coverage={result['coverage']:.3f}, "
            f"label={label_name(result['label'])}"
        )
    print("\n10 highest coverage items:")
    for result in reversed(ordered[-10:]):
        print(
            f"- {result['set']} {result['id']}: coverage={result['coverage']:.3f}, "
            f"label={label_name(result['label'])}"
        )


if __name__ == "__main__":
    main()
