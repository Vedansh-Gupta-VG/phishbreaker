import argparse
import os

import pandas as pd

from src.feature_extraction import extract_basic_features


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--input",
        default="data/raw/phishtank_dataset.csv",
        help="Current training dataset",
    )
    parser.add_argument(
        "--phishtank", required=True, help="Path to verified_online.csv"
    )
    parser.add_argument(
        "--n_free_host",
        type=int,
        default=10000,
        help="How many free-hosting phishing URLs to add",
    )
    parser.add_argument(
        "--n_random",
        type=int,
        default=5000,
        help="How many other random phishing URLs to add",
    )
    parser.add_argument("--out", default="data/raw/phishtank_dataset.csv")
    args = parser.parse_args()

    # Load current dataset
    df = pd.read_csv(args.input)

    # Load PhishTank
    print(f"Loading PhishTank data from {args.phishtank}...")
    pt = pd.read_csv(args.phishtank)
    if "verified" in pt.columns:
        pt = pt[pt["verified"].astype(str).str.lower() == "yes"]

    pt = pt[["url"]].dropna().drop_duplicates()

    # Exclude URLs already in the training set
    existing_urls = set(df["url"].astype(str))
    pt = pt[~pt["url"].isin(existing_urls)]

    print(f"Extracting basic features for {len(pt)} URLs to identify free hosts...")

    # Fast check just for the domain
    def is_free_host(url):
        try:
            return extract_basic_features(url)["on_free_hosting_platform"] == 1
        except Exception: # noqa: BLE001
            return False

    pt["is_free_host"] = pt["url"].apply(is_free_host)

    free_hosts = pt[pt["is_free_host"] == True]
    others = pt[pt["is_free_host"] == False]

    # Sample
    n_free = min(args.n_free_host, len(free_hosts))
    n_other = min(args.n_random, len(others))

    sampled_free = free_hosts.sample(n=n_free, random_state=42)
    sampled_others = others.sample(n=n_other, random_state=42)

    print(
        f"Adding {n_free} free-hosting phishing URLs and {n_other} other phishing URLs."
    )

    new_rows = pd.concat([sampled_free, sampled_others])
    new_rows["type"] = "phishing"
    new_rows = new_rows[["url", "type"]]

    combined = pd.concat([df[["url", "type"]], new_rows], ignore_index=True)
    combined = combined.drop_duplicates(subset=["url"]).sample(frac=1, random_state=42)

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    combined.to_csv(args.out, index=False)

    print(f"Total rows in new dataset: {len(combined)}")


if __name__ == "__main__":
    main()
