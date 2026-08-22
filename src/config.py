"""
Centralized application configuration.
Everything is sourced from environment variables so the same code runs
identically in local dev, Docker, and any PaaS (Render/Railway/Fly.io/etc).
"""

import os
from pathlib import Path

from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent

# Load variables from a .env file in the project root (if present) into the
# real environment before Config reads anything. Safe to call even when no
# .env file exists (e.g. in production, where real env vars are set by the
# host instead) - it just does nothing in that case.
load_dotenv(ROOT_DIR / ".env")


def _bool_env(name: str, default: bool) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


class Config:
    # --- Core ---
    # Security note: in production, set SECRET_KEY environment variable to a random string.
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-change-me")
    DEBUG = _bool_env("FLASK_DEBUG", False)
    ENV = os.getenv("FLASK_ENV", "production")

    # --- Model / prediction ---
    MODEL_PATH = os.getenv("MODEL_PATH", str(ROOT_DIR / "phishguard_model.pkl"))
    PHISHING_THRESHOLD = float(os.getenv("PHISHING_THRESHOLD", "0.8"))
    ML_WEIGHT = float(os.getenv("ML_WEIGHT", "0.65"))
    VT_WEIGHT = float(os.getenv("VT_WEIGHT", "0.35"))
    INCLUDE_NETWORK_FEATURES = _bool_env("INCLUDE_NETWORK_FEATURES", False)

    # --- VirusTotal ---
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
    VT_TIMEOUT_SECONDS = int(os.getenv("VT_TIMEOUT_SECONDS", "10"))

    # --- Rate limiting ---
    RATELIMIT_ENABLED = _bool_env("RATELIMIT_ENABLED", True)
    RATELIMIT_DEFAULT = os.getenv("RATELIMIT_DEFAULT", "30 per minute")
    RATELIMIT_CHECK = os.getenv("RATELIMIT_CHECK", "10 per minute")
    RATELIMIT_STORAGE_URI = os.getenv("RATELIMIT_STORAGE_URI", "memory://")

    # --- Logging ---
    LOG_DIR = os.getenv("LOG_DIR", str(ROOT_DIR / "data" / "logs"))
    LOG_PREDICTIONS = _bool_env("LOG_PREDICTIONS", True)

    # --- Data paths ---
    WHITELIST_PATH = os.getenv(
        "WHITELIST_PATH", str(ROOT_DIR / "data" / "whitelist.txt")
    )
