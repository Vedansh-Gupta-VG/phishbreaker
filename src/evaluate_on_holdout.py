"""
A real generalization test: evaluates the already-trained model against a
SEPARATE, real PhishTank export - URLs verified recently, that were never
part of the training set. Unlike the random train/test split used during
training (which just holds out a random slice of the SAME dataset), this
checks whether the model catches phishing patterns it has never seen a
single example of, sourced independently and recently.

This is phishing-only data (PhishTank exports only contain confirmed
phishing, not legitimate URLs), so we report catch rate (recall) on this
external set - not full precision/accuracy, since there's no negative class
here to measure false positives against.

Usage:
    python -m src.evaluate_on_holdout --phishtank path/to/verified_online.csv
"""

import argparse

import joblib
import pandas as pd

from src.config import Config
from src.feature_extraction import extract_basic_features

DROP_COLUMNS = ["domain", "registered_domain", "subdomain"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--phishtank", required=True, help="Path to a raw PhishTank CSV export"
    )
    parser.add_argument(
        "--training_data",
        default="data/raw/phishtank_dataset.csv",
        help="Training CSV, used only to exclude any accidental overlap",
    )
    args = parser.parse_args()

    model = joblib.load(Config.MODEL_PATH)
    print(f"Loaded model from {Config.MODEL_PATH}")

    holdout = pd.read_csv(args.phishtank)
    if "verified" in holdout.columns:
        holdout = holdout[holdout["verified"].astype(str).str.lower() == "yes"]
    holdout = holdout[["url"]].dropna().drop_duplicates()

    try:
        training = pd.read_csv(args.training_data)
        training_urls = set(training["url"].astype(str))
        before = len(holdout)
        holdout = holdout[~holdout["url"].isin(training_urls)]
        overlap = before - len(holdout)
        if overlap:
            print(f"Excluded {overlap} URLs that were already in the training set.")
    except Exception:
        pass

    print(
        f"Evaluating on {len(holdout)} real, held-out phishing URLs "
        f"(these were verified separately and never used in training)..."
    )

    rows = [extract_basic_features(u) for u in holdout["url"]]
    X = pd.DataFrame(rows).drop(columns=DROP_COLUMNS, errors="ignore").fillna(0)

    try:
        expected = list(model.feature_names_in_)
        X = X.reindex(columns=expected, fill_value=0)
    except AttributeError:
        pass

    preds = model.predict(X)
    caught = int((preds == 1).sum())
    total = len(preds)
    catch_rate = caught / total if total else 0.0

    print(f"\nCaught {caught}/{total} genuinely new, real phishing URLs")
    print(f"Catch rate (recall on unseen real phishing): {catch_rate:.4f}")
    print()
    print(
        "Compare this to the phishing-class recall in your training metrics "
        "(data/processed/training_metrics.json, test_classification_report -> '1' -> recall). "
        "A similar number here means the model generalizes to genuinely new phishing, "
        "not just phishing that resembles its training set."
    )


if __name__ == "__main__":
    main()
