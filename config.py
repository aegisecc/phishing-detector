"""Centralized configuration. Every value can be overridden with an env var."""
from __future__ import annotations

import os
from pathlib import Path


def _env_float(name: str, default: float) -> float:
    return float(os.environ.get(name, default))


def _env_int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("PHISH_DATA_DIR", BASE_DIR / "data"))
RAW_DIR = DATA_DIR / "phishtank_raw"
PROCESSED_DIR = DATA_DIR / "processed"
MODELS_DIR = Path(os.environ.get("PHISH_MODELS_DIR", BASE_DIR / "ml" / "models"))
# Secrets generated on first run (API key, model signing key, feedback DB). Gitignored.
INSTANCE_DIR = Path(os.environ.get("PHISH_INSTANCE_DIR", BASE_DIR / "instance"))
RETRAINING_LOG = Path(os.environ.get("PHISH_RETRAIN_LOG", BASE_DIR / "retraining_log.json"))

# --- Scoring -----------------------------------------------------------------
RISK_THRESHOLD_HIGH = _env_float("RISK_THRESHOLD_HIGH", 0.6)
RISK_THRESHOLD_MEDIUM = _env_float("RISK_THRESHOLD_MEDIUM", 0.3)
# Registered domains in the Tranco top-N are treated as known-good and their
# score is capped (popular sites are the main source of false positives).
POPULAR_DOMAIN_TOP_N = _env_int("POPULAR_DOMAIN_TOP_N", 10000)
POPULAR_DOMAIN_SCORE_CAP = _env_float("POPULAR_DOMAIN_SCORE_CAP", 0.25)

# --- Retraining --------------------------------------------------------------
RETRAIN_TRIGGER_SAMPLES = _env_int("RETRAIN_TRIGGER_SAMPLES", 500)
# A candidate model is deployed only if precision does not drop and F1 does not
# drop by more than this much versus production on the same held-out test set.
RETRAIN_F1_TOLERANCE = _env_float("RETRAIN_F1_TOLERANCE", 0.005)

# --- API ---------------------------------------------------------------------
API_RATE_LIMIT = os.environ.get("API_RATE_LIMIT", "60 per minute")
FEEDBACK_RATE_LIMIT = os.environ.get("FEEDBACK_RATE_LIMIT", "10 per minute")
DNS_CACHE_TTL = _env_int("DNS_CACHE_TTL", 3600)
ANALYSIS_CACHE_TTL = _env_int("ANALYSIS_CACHE_TTL", 900)
# Total wall-clock budget for network feature extraction (spec: < 2 s).
ANALYSIS_BUDGET_SECONDS = _env_float("ANALYSIS_BUDGET_SECONDS", 1.8)
MAX_URL_LENGTH = 2048
# Comma-separated list of browser origins allowed via CORS. The extension's
# service worker does NOT need CORS (host permissions bypass it), so the
# default is empty = CORS disabled.
CORS_ORIGINS = [o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()]

PHISHTANK_API_KEY = os.environ.get("PHISHTANK_API_KEY")
PHISHTANK_USER_AGENT = os.environ.get("PHISHTANK_USER_AGENT", "phishtank/phish-detector")

# --- Outbound fetches (content / SSL features) --------------------------------
FETCH_TIMEOUT = _env_float("FETCH_TIMEOUT", 3.0)
FETCH_MAX_BYTES = _env_int("FETCH_MAX_BYTES", 512 * 1024)
FETCH_MAX_REDIRECTS = _env_int("FETCH_MAX_REDIRECTS", 5)
FETCH_USER_AGENT = "Mozilla/5.0 (compatible; PhishDetector/1.0; +security-scan)"
