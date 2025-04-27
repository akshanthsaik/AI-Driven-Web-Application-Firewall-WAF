"""Paths and settings shared by every component. Override settings with env vars."""

import os
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = ROOT_DIR / "data"
RAW_DATA_FILE = DATA_DIR / "raw" / "csic_database.csv"
PROCESSED_DIR = DATA_DIR / "processed"
FEATURES_FILE = PROCESSED_DIR / "processed_features.csv"
LABELS_FILE = PROCESSED_DIR / "labels.csv"

MODEL_DIR = ROOT_DIR / "models"
MODEL_PATH = MODEL_DIR / "waf_model.pkl"

LOGS_DIR = ROOT_DIR / "logs"
ATTACK_LOG = LOGS_DIR / "attack.log"
ACCESS_LOG = LOGS_DIR / "access.log"

DB_PATH = Path(os.environ.get("WAF_DB_PATH", DATA_DIR / "waf.db"))
BLOCKED_PAGE = ROOT_DIR / "Backend" / "blocked.html"

WAF_HOST = os.environ.get("WAF_HOST", "127.0.0.1")
WAF_PORT = int(os.environ.get("WAF_PORT", "8080"))
UPSTREAM_URL = os.environ.get("WAF_UPSTREAM", "http://127.0.0.1:8000").rstrip("/")
BLOCK_THRESHOLD = float(os.environ.get("WAF_THRESHOLD", "0.5"))
MAX_BODY_BYTES = int(os.environ.get("WAF_MAX_BODY_BYTES", str(1024 * 1024)))

# Exact request paths (no query string) that skip ML inspection. Browsers request
# /favicon.ico automatically; it isn't in the training data and would be flagged.
ALLOWLIST_PATHS: set[str] = {"/favicon.ico"}
