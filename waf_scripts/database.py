"""SQLite storage for blocked requests. Used by the proxy (writes) and dashboard (reads)."""

import sqlite3
from datetime import datetime

from waf_scripts.config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS attacks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ip          TEXT NOT NULL,
    method      TEXT NOT NULL DEFAULT 'GET',
    request     TEXT NOT NULL,
    attack_type TEXT,
    confidence  REAL,
    timestamp   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attacks_timestamp ON attacks (timestamp);
"""


def connect(path=DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(path=DB_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with connect(path) as conn:
        conn.executescript(SCHEMA)


def log_attack(ip, method, request, attack_type, confidence, path=DB_PATH) -> None:
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = connect(path)
    try:
        with conn:
            conn.execute(
                "INSERT INTO attacks (ip, method, request, attack_type, confidence, timestamp) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (ip, method, request, attack_type, float(confidence), timestamp),
            )
    finally:
        conn.close()


if __name__ == "__main__":
    init_db()
    print(f"Database ready at {DB_PATH}")
