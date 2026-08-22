"""
Merges a raw PhishTank CSV export (with columns like phish_id, url,
phish_detail_url, submission_time, verified, verification_time, online,
target) and a raw Tranco CSV export (columns: rank, domain) into the single
data/raw/phishtank_dataset.csv file that src/model_train.py expects
(columns: url, type).

Usage:
    python -m src.build_dataset \
        --phishtank path/to/verified_online.csv \
        --tranco path/to/tranco-top-1m.csv \
        --limit 8000

Only rows with verified == "yes" are kept from the PhishTank export (matches
what PhishTank itself calls a confirmed phish, rather than an unreviewed
submission).
"""

import argparse
import os

import pandas as pd


def load_phishtank(path: str, limit: int) -> pd.DataFrame:
    df = pd.read_csv(path)
    if "verified" in df.columns:
        df = df[df["verified"].astype(str).str.lower() == "yes"]
    df = df[["url"]].dropna().drop_duplicates()
    if limit:
        df = df.head(limit)
    df["type"] = "phishing"
    return df


def load_tranco(path: str, limit: int) -> pd.DataFrame:
    df = pd.read_csv(path, header=None, names=["rank", "domain"])
    df = df.dropna(subset=["domain"]).drop_duplicates(subset=["domain"])
    if limit:
        df = df.head(limit)
    df["url"] = "https://" + df["domain"].astype(str)
    df["type"] = "benign"
    return df[["url", "type"]]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--phishtank", required=True, help="Path to raw PhishTank CSV export"
    )
    parser.add_argument("--tranco", required=True, help="Path to raw Tranco CSV export")
    parser.add_argument("--limit", type=int, default=8000, help="Max rows per class")
    parser.add_argument("--out", default="data/raw/phishtank_dataset.csv")
    args = parser.parse_args()

    phishing = load_phishtank(args.phishtank, args.limit)
    legit = load_tranco(args.tranco, args.limit)

    combined = pd.concat([phishing, legit], ignore_index=True).sample(
        frac=1, random_state=42
    )

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    combined.to_csv(args.out, index=False)

    print(f"Phishing rows: {len(phishing)}")
    print(f"Legitimate rows: {len(legit)}")
    print(f"Total: {len(combined)} -> written to {args.out}")


if __name__ == "__main__":
    main()
