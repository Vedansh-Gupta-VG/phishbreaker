"""
Adds genuine bare-domain examples to the BENIGN class from Tranco.

Usage:
    python -m src.augment_dataset --tranco path/to/tranco.csv --n 15000
"""

import argparse
import os

import pandas as pd


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="data/raw/phishtank_dataset.csv")
    parser.add_argument(
        "--tranco", required=True, help="Path to raw Tranco CSV (rank,domain)"
    )
    parser.add_argument(
        "--n", type=int, default=15000, help="How many bare benign domains to add"
    )
    parser.add_argument("--out", default="data/raw/phishtank_dataset.csv")
    args = parser.parse_args()

    df = pd.read_csv(args.input)
    df.columns = [c.strip().lower() for c in df.columns]
    if "type" not in df.columns and "label" in df.columns:
        df = df.rename(columns={"label": "type"})

    tranco = pd.read_csv(args.tranco, header=None, names=["rank", "domain"])
    tranco = tranco.dropna(subset=["domain"]).drop_duplicates(subset=["domain"])

    # Skip domains already present as full URLs in the phishing set to avoid
    # accidentally "whitelisting" something already labeled elsewhere - just
    # a basic safety check, not a correctness requirement.
    existing_domains = set(
        df["url"]
        .astype(str)
        .str.replace(r"^https?://", "", regex=True)
        .str.split("/")
        .str[0]
        .str.lower()
    )
    tranco = tranco[~tranco["domain"].str.lower().isin(existing_domains)]

    sample = tranco.sample(n=min(args.n, len(tranco)), random_state=42)
    bare_rows = pd.DataFrame(
        {
            "url": "https://" + sample["domain"].astype(str),
            "type": "benign",
        }
    )

    combined = pd.concat([df[["url", "type"]], bare_rows], ignore_index=True)
    combined = combined.drop_duplicates(subset=["url"]).sample(frac=1, random_state=42)

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    combined.to_csv(args.out, index=False)

    print(f"Added {len(bare_rows)} bare-domain benign examples.")
    print(combined["type"].value_counts())
    print(f"Total: {len(combined)} -> written to {args.out}")


if __name__ == "__main__":
    main()
