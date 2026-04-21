"""Optional CSV loaders.

If users place CSV files in `ml-api/data/`, these are preferred over the
embedded sample dataset. Expected schemas:

- urls.csv  : columns `url`, `label` (label: 0 safe, 1 phishing)
- emails.csv: columns `text`, `label` (label: 0 safe, 1 phishing)
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Tuple

import pandas as pd


DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def _load_csv(path: Path, text_col: str) -> Optional[Tuple[List[str], List[int]]]:
    if not path.exists():
        return None
    df = pd.read_csv(path)
    if text_col not in df.columns or "label" not in df.columns:
        return None
    df = df.dropna(subset=[text_col, "label"])
    texts = df[text_col].astype(str).tolist()
    labels = df["label"].astype(int).tolist()
    return texts, labels


def try_load_urls_csv() -> Optional[Tuple[List[str], List[int]]]:
    return _load_csv(DATA_DIR / "urls.csv", "url")


def try_load_emails_csv() -> Optional[Tuple[List[str], List[int]]]:
    return _load_csv(DATA_DIR / "emails.csv", "text")
