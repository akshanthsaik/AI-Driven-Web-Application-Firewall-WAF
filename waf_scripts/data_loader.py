"""Turn the raw CSIC 2010 CSV into model-ready features using the shared extractor."""

import re
import sys
from urllib.parse import urlsplit

import pandas as pd

from waf_scripts.config import FEATURES_FILE, LABELS_FILE, PROCESSED_DIR, RAW_DATA_FILE
from waf_scripts.features import FEATURE_NAMES, extract_features


def url_to_target(url: str) -> str:
    """'http://localhost:8080/a/b.jsp?x=1 HTTP/1.1' -> '/a/b.jsp?x=1' (what a proxy sees)."""
    url = re.sub(r"\s+HTTP/\d\.\d\s*$", "", str(url))
    parts = urlsplit(url)
    return parts.path + (f"?{parts.query}" if parts.query else "")


def load_data(raw_file=RAW_DATA_FILE):
    if not raw_file.exists():
        sys.exit(
            f"Dataset not found at {raw_file}.\n"
            "Download the CSIC 2010 HTTP dataset (CSV) and save it there."
        )

    df = pd.read_csv(raw_file, encoding="latin1")
    print(f"Loaded {len(df)} rows from {raw_file}")

    y = df["classification"].astype(int).rename("label")
    targets = df["URL"].fillna("").map(url_to_target)
    bodies = df["content"].fillna("").astype(str)

    X = pd.DataFrame(
        [extract_features(t, b) for t, b in zip(targets, bodies)], columns=FEATURE_NAMES
    )

    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    X.to_csv(FEATURES_FILE, index=False)
    y.to_csv(LABELS_FILE, index=False, header=True)

    print(f"Saved features {X.shape} -> {FEATURES_FILE}")
    print(f"Attacks: {int((y == 1).sum())}, normal: {int((y == 0).sum())}")
    return X, y


if __name__ == "__main__":
    load_data()
