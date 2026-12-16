"""Build a compact reputation list from the ranked Tranco CSV."""

from __future__ import annotations

import csv
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "data" / "raw" / "top-1m.csv"
OUTPUT = ROOT / "data" / "reputation_top100k.txt"
DOMAIN_LIMIT = 100_000


def build_reputation_list() -> int:
    count = 0
    with SOURCE.open("r", encoding="utf-8", newline="") as source:
        reader = csv.reader(source)
        with OUTPUT.open("w", encoding="utf-8", newline="\n") as output:
            for row in reader:
                if count >= DOMAIN_LIMIT:
                    break
                if len(row) < 2 or not row[1].strip():
                    raise ValueError(f"Invalid reputation source row: {row!r}")
                output.write(row[1].strip() + "\n")
                count += 1
    print(f"Wrote {count:,} domains to {OUTPUT}")
    return count


if __name__ == "__main__":
    build_reputation_list()
