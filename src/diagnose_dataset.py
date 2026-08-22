"""
Checks whether "bare" URLs (just a domain, no path - e.g. "google.com")
are underrepresented in one class vs the other in your training data.

If benign URLs in your dataset almost always have a path (because they were
scraped from real browsing history / crawls) while phishing URLs are more
evenly split between bare and path-having, the model never gets a clear
example of "bare domain + legitimate" during training - so it has weak,
possibly wrong, signal on exactly that input shape. This is a data gap,
not a model flaw, and it's fixable by adding real bare-domain benign
examples (see augment_dataset.py) rather than just tuning the model further.

Usage:
    python -m src.diagnose_dataset
"""

import os
from urllib.parse import urlparse

import pandas as pd

DATA_PATH = os.getenv("TRAIN_DATA_PATH", "data/raw/phishtank_dataset.csv")


def has_no_path(url: str) -> bool:
    try:
        parsed = urlparse(url if "://" in url else "https://" + url)
        return (parsed.path or "") in ("", "/")
    except ValueError:
        return False


def main():
    df = pd.read_csv(DATA_PATH)
    df = df.rename(columns={"type": "label"}) if "type" in df.columns else df
    df["bare"] = df["url"].apply(has_no_path)

    print("Fraction of URLs with NO path, per class:")
    print(df.groupby("label")["bare"].mean())
    print()
    print("Raw counts:")
    print(df.groupby(["label", "bare"]).size())
    print()
    print("If the 'bare' fraction is dramatically different between classes")
    print("(e.g. benign has almost none, phishing has some), the model has")
    print("little or no clean example of 'bare domain + legitimate' to learn")
    print("from - which explains misclassifying real bare domains like")
    print("google.com or a friend's portfolio site.")


if __name__ == "__main__":
    main()
