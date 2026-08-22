"""
Converts the Kaggle "Phishing Site URLs" dataset (columns: URL, Label with
values "bad"/"good") into the url,type format src/model_train.py expects.

Usage:
    python -m src.build_dataset_kaggle --input path/to/phishing_site_urls.csv
"""

import argparse
import os

import pandas as pd

LABEL_MAP = {"bad": "phishing", "good": "benign"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, help="Path to the Kaggle CSV")
    parser.add_argument("--out", default="data/raw/phishtank_dataset.csv")
    parser.add_argument(
        "--limit_per_class", type=int, default=None, help="Optional cap per class"
    )
    args = parser.parse_args()

    df = pd.read_csv(args.input)

    # normalize whatever casing/whitespace the source file has
    df.columns = [c.strip() for c in df.columns]
    url_col = "URL" if "URL" in df.columns else "url"
    label_col = "Label" if "Label" in df.columns else "label"

    df = df[[url_col, label_col]].dropna()
    df.columns = ["url", "type"]
    df["type"] = df["type"].str.strip().str.lower().map(LABEL_MAP)
    df = df.dropna(subset=["type"])  # drops any unexpected label values

    if args.limit_per_class:
        df = df.groupby("type", group_keys=False).apply(
            lambda g: g.head(args.limit_per_class)
        )

    df = df.drop_duplicates(subset=["url"]).sample(frac=1, random_state=42)

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    df.to_csv(args.out, index=False)

    print(df["type"].value_counts())
    print(f"Total: {len(df)} -> written to {args.out}")


if __name__ == "__main__":
    main()
