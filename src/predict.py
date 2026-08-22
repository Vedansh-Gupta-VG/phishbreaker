"""
Loads the trained model, runs feature extraction, optionally enriches with
VirusTotal, and computes a single 0-100 "safe_score".
"""

import os

import joblib
import pandas as pd

from src.config import Config
from src.feature_extraction import extract_features
from src.reputation import query_virustotal_url
from urllib.parse import urlparse

_model = None
_model_load_error: str | None = None


def _load_model():
    global _model, _model_load_error
    if _model is not None or _model_load_error is not None:
        return
    if not os.path.exists(Config.MODEL_PATH):
        _model_load_error = (
            f"Model file not found at {Config.MODEL_PATH}. "
            "Run `python -m src.generate_synthetic_data && python -m src.model_train` "
            "(or supply real training data) to create it."
        )
        return
    try:
        _model = joblib.load(Config.MODEL_PATH)
    except Exception as e:  # noqa: BLE001
        _model_load_error = f"Failed to load model: {e}"


_whitelist = set()
if os.path.exists(Config.WHITELIST_PATH):
    try:
        with open(Config.WHITELIST_PATH, "r", encoding="utf8") as f:
            _whitelist = {line.strip().lower() for line in f if line.strip()}
    except OSError:
        _whitelist = set()


def is_whitelisted(url: str, registered_domain: str, subdomain: str) -> bool:
    if not registered_domain or registered_domain.lower() not in _whitelist:
        return False
    
    sub_lower = subdomain.lower() if subdomain else ""
    reg_lower = registered_domain.lower()

    # Specifically target abused free-hosting and docs subdomains on Google
    if reg_lower == "google.com":
        if sub_lower in {"docs", "business", "sites", "forms", "drive", "storage", "script"}:
            return False
            
    # For all other legitimate domains in the whitelist (like whatsapp.com or github.com),
    # trust them completely regardless of path length or subdomain.
    return True


def model_status() -> dict:
    """Used by /health and the UI to report whether real predictions are available."""
    _load_model()
    return {"loaded": _model is not None, "error": _model_load_error}


def _compute_safe_score(model_prob, vt_score, weights=None) -> float:
    w_model, w_vt = weights or (Config.ML_WEIGHT, Config.VT_WEIGHT)
    
    safety_model = 0.5 if model_prob is None else 1.0 - float(model_prob)
    
    # VirusTotal engines are highly sensitive. Even a small % of engines flagging
    # a site means it's highly dangerous. We amplify the VT score penalty.
    if vt_score is None:
        safety_vt = 0.5
    else:
        # If >= 5% of engines flag it, safety is 0. 
        # Otherwise scale it aggressively (e.g., 3% flags -> 40% safe).
        safety_vt = 0.0 if float(vt_score) >= 0.05 else max(0.0, 1.0 - (float(vt_score) * 20.0))

    # In security, an average dilutes danger. If EITHER the ML model or VirusTotal 
    # detects danger, the final score must reflect that maximum danger.
    score = min(safety_model, safety_vt)
    
    return round(float(score) * 100.0)


def predict_url(
    url: str,
    phishing_threshold: float | None = None,
    include_reputation: bool = True,
) -> dict:
    """
    Returns:
    {
      "label": "Phishing" | "Legitimate",
      "model_prob": float or None,
      "vt": {...} or None,
      "safe_score": float,   # 0..100, higher = safer
      "features": {...},
      "model_available": bool,
    }
    """
    if phishing_threshold is None:
        phishing_threshold = Config.PHISHING_THRESHOLD

    _load_model()

    feats = extract_features(url, include_network=Config.INCLUDE_NETWORK_FEATURES)
    registered = feats.get("registered_domain") or feats.get("domain") or ""
    subdomain = feats.get("subdomain") or ""

    if is_whitelisted(url, registered, subdomain):
        return {
            "label": "Legitimate",
            "model_prob": 0.0,
            "vt": None,
            "safe_score": 100.0,
            "features": feats,
            "model_available": _model is not None,
            "note": "domain is whitelisted",
        }

    model_prob = None
    if _model is not None:
        df = pd.DataFrame([feats])
        df = df.drop(
            columns=["domain", "registered_domain", "subdomain"], errors="ignore"
        )
        df = df.fillna(0)
        try:
            expected = list(_model.feature_names_in_)
            df = df.reindex(columns=expected, fill_value=0)
        except AttributeError:
            pass

        try:
            if hasattr(_model, "predict_proba"):
                probs = _model.predict_proba(df)[0]
                classes = list(getattr(_model, "classes_", [0, 1]))
                idx = classes.index(1) if 1 in classes else -1
                model_prob = float(probs[idx])
            else:
                model_prob = float(_model.predict(df)[0])
        except (ValueError, IndexError):
            model_prob = None

    vt = None
    vt_score = None
    if include_reputation:
        try:
            vt = query_virustotal_url(url)
            if isinstance(vt, dict):
                vt_score = vt.get("vt_score")
        except (AttributeError, TypeError):
            vt = None

    safe_score = _compute_safe_score(model_prob, vt_score)

    # Label is derived from the safe_score (0-100 bands) so they always agree.
    label = "Phishing" if safe_score < 50 else "Legitimate"

    return {
        "label": label,
        "model_prob": round(model_prob, 4) if model_prob is not None else None,
        "vt": vt,
        "safe_score": safe_score,
        "features": feats,
        "model_available": _model is not None,
    }
