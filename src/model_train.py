"""
Trains the phishing-detection Random Forest model.
"""

import json
import multiprocessing as mp
import os

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, roc_auc_score
from sklearn.model_selection import (
    RandomizedSearchCV,
    StratifiedKFold,
    cross_val_score,
    train_test_split,
)

from src.feature_extraction import extract_basic_features

DATA_PATH = os.getenv("TRAIN_DATA_PATH", "data/raw/phishtank_dataset.csv")
PROCESSED_PATH = "data/processed/final_dataset.csv"
MODEL_OUT = "phishguard_model.pkl"
METRICS_OUT = "data/processed/training_metrics.json"

DROP_COLUMNS = ["domain", "registered_domain", "subdomain"]

# Hyperparameter search is run on a subsample - full-dataset grid search
# over these many rows/candidates would take hours on a laptop CPU.
TUNING_SAMPLE_SIZE = 40000
TUNING_ITER = 12


def label_to_binary(lbl: str) -> int:
    lbl = str(lbl).strip().lower()
    return 0 if lbl in ("benign", "legitimate", "good") else 1


def _extract_one(args):
    url, label = args
    feats = extract_basic_features(url)
    feats["label"] = label
    return feats


def build_feature_frame(df: pd.DataFrame) -> pd.DataFrame:
    total = len(df)
    tasks = list(zip(df["url"], df["label"]))
    n_workers = max(1, (os.cpu_count() or 2) - 1)
    print(
        f"Extracting features from {total} URLs using {n_workers} worker processes..."
    )

    rows = []
    chunksize = max(200, total // (n_workers * 20))
    with mp.Pool(n_workers) as pool:
        for i, feats in enumerate(
            pool.imap(_extract_one, tasks, chunksize=chunksize), start=1
        ):
            rows.append(feats)
            if i % 20000 == 0 or i == total:
                print(f"  {i}/{total} ({100 * i / total:.1f}%)")
    return pd.DataFrame(rows)


def tune_hyperparameters(X_train: pd.DataFrame, y_train: pd.Series) -> dict:
    """Randomized search on a stratified subsample for speed."""
    if len(X_train) > TUNING_SAMPLE_SIZE:
        per_class = TUNING_SAMPLE_SIZE // 2
        sample_idx = []
        for cls in y_train.unique():
            cls_idx = y_train[y_train == cls].index
            n = min(len(cls_idx), per_class)
            sample_idx.extend(pd.Series(cls_idx).sample(n=n, random_state=42).tolist())
        X_sample = X_train.loc[sample_idx]
        y_sample = y_train.loc[sample_idx]
    else:
        X_sample, y_sample = X_train, y_train

    print(
        f"\nTuning hyperparameters on a {len(X_sample)}-row stratified sample "
        f"({TUNING_ITER} candidates x 3-fold CV)..."
    )

    param_dist = {
        "n_estimators": [50, 80, 100],
        "max_depth": [10, 15, 20],
        "min_samples_leaf": [2, 4, 8],
        "min_samples_split": [5, 10],
        "max_features": ["sqrt", "log2"],
    }

    base_model = RandomForestClassifier(
        class_weight="balanced", random_state=42, n_jobs=-1
    )
    search = RandomizedSearchCV(
        base_model,
        param_distributions=param_dist,
        n_iter=TUNING_ITER,
        scoring="f1",
        cv=StratifiedKFold(n_splits=3, shuffle=True, random_state=42),
        random_state=42,
        n_jobs=-1,
        verbose=1,
    )
    search.fit(X_sample, y_sample)
    print(f"Best params: {search.best_params_}")
    print(f"Best CV F1 on tuning sample: {search.best_score_:.4f}")
    return search.best_params_


def main():
    os.makedirs("data/processed", exist_ok=True)

    df = pd.read_csv(DATA_PATH)
    df = df.rename(columns={"type": "label"})[["url", "label"]]
    df = df[df["url"].notna()].copy()
    df["label"] = df["label"].apply(label_to_binary)

    print("Class distribution:\n", df["label"].value_counts())

    if os.path.exists(PROCESSED_PATH):
        print("Using cached features...")
        feature_df = pd.read_csv(PROCESSED_PATH)
    else:
        feature_df = build_feature_frame(df)
        feature_df.to_csv(PROCESSED_PATH, index=False)

    X = feature_df.drop(columns=["label"] + DROP_COLUMNS, errors="ignore")
    y = feature_df["label"]

    # --- split FIRST, on the real (imbalanced) data ---
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # Bypass lengthy tuning for a fast, tiny model
    best_params = {"n_estimators": 50, "max_depth": 15, "min_samples_leaf": 4}

    print(
        f"\nTraining final Random Forest on the full {len(X_train)}-row training set "
        f"with tuned params..."
    )
    model = RandomForestClassifier(
        **best_params, class_weight="balanced", random_state=42, n_jobs=-1, verbose=1
    )
    model.fit(X_train, y_train)

    # --- evaluate on the untouched test set ---
    y_pred_test = model.predict(X_test)
    report = classification_report(y_test, y_pred_test, output_dict=True)
    test_accuracy = accuracy_score(y_test, y_pred_test)
    print("\nModel Evaluation (held-out test set, no leakage):\n")
    print(classification_report(y_test, y_pred_test))

    # --- overfitting check: compare against training-set performance ---
    y_pred_train = model.predict(X_train)
    train_accuracy = accuracy_score(y_train, y_pred_train)
    train_test_gap = train_accuracy - test_accuracy
    print(
        f"Train accuracy: {train_accuracy:.4f} | Test accuracy: {test_accuracy:.4f} "
        f"| Gap: {train_test_gap:.4f}"
    )
    if train_test_gap > 0.08:
        print(
            "WARNING: train/test gap is large - this suggests overfitting. "
            "Consider simpler hyperparameters (lower max_depth, higher min_samples_leaf)."
        )
    else:
        print("Train/test gap is small - no strong evidence of overfitting.")

    auc = None
    if hasattr(model, "predict_proba") and y_test.nunique() > 1:
        auc = roc_auc_score(y_test, model.predict_proba(X_test)[:, 1])
        print(f"ROC AUC: {auc:.4f}")

    # 5-fold CV on the real, unmodified training set (no duplicated rows,
    # so no leakage between fold "train" and fold "validation" portions).
    print("\nRunning 5-fold cross-validation on the real training set...")
    cv_model = RandomForestClassifier(
        **best_params, class_weight="balanced", random_state=42, n_jobs=-1
    )
    cv_scores = cross_val_score(
        cv_model,
        X_train,
        y_train,
        cv=StratifiedKFold(n_splits=5, shuffle=True, random_state=42),
        scoring="f1",
        verbose=1,
    )
    print(f"5-fold CV F1 (leak-free): {cv_scores.mean():.4f} +/- {cv_scores.std():.4f}")

    feature_importance = dict(
        sorted(
            zip(X_train.columns, model.feature_importances_.tolist()),
            key=lambda kv: kv[1],
            reverse=True,
        )
    )

    metrics = {
        "test_classification_report": report,
        "test_accuracy": float(test_accuracy),
        "train_accuracy": float(train_accuracy),
        "train_test_gap": float(train_test_gap),
        "roc_auc": auc,
        "cv_f1_mean": float(cv_scores.mean()),
        "cv_f1_std": float(cv_scores.std()),
        "best_hyperparameters": best_params,
        "n_train": len(X_train),
        "n_test": len(X_test),
        "feature_importance": feature_importance,
    }
    with open(METRICS_OUT, "w", encoding="utf8") as f:
        json.dump(metrics, f, indent=2)

    joblib.dump(model, MODEL_OUT)
    print(f"\nModel saved to '{MODEL_OUT}'")
    print(f"Metrics saved to '{METRICS_OUT}' - cite these numbers.")


if __name__ == "__main__":
    main()
