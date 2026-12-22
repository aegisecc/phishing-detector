"""User feedback store (SQLite).

Feedback is a data-poisoning vector: anyone holding an API key could mass-report
phishing pages as "legitimate" to teach the model to miss them. So feedback is
quarantined as ``pending`` and only rows a human approves
(``python -m ml.review_feedback``) are used for retraining.
"""
from __future__ import annotations

import datetime as dt
import sqlite3
import threading
from pathlib import Path

import config

MAX_PENDING = 20000
LABELS = ("phishing", "legitimate")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL,
    registered_domain TEXT NOT NULL,
    label TEXT NOT NULL CHECK (label IN ('phishing', 'legitimate')),
    predicted_score REAL,
    comment TEXT,
    client TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    created_at TEXT NOT NULL,
    reviewed_at TEXT,
    UNIQUE (url, label, client)
);
CREATE INDEX IF NOT EXISTS feedback_status ON feedback(status);
"""


class FeedbackFull(Exception):
    pass


class FeedbackStore:
    def __init__(self, path: Path | None = None):
        self.path = Path(path or config.INSTANCE_DIR / "feedback.db")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._conn() as c:
            c.executescript(_SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        return conn

    def add(self, url: str, registered_domain: str, label: str, client: str,
            predicted_score: float | None = None, comment: str | None = None) -> bool:
        """Insert feedback; returns False for a duplicate from the same client."""
        if label not in LABELS:
            raise ValueError("bad label")
        with self._lock, self._conn() as c:
            pending = c.execute("SELECT COUNT(*) FROM feedback WHERE status='pending'").fetchone()[0]
            if pending >= MAX_PENDING:
                raise FeedbackFull()
            cur = c.execute(
                "INSERT OR IGNORE INTO feedback (url, registered_domain, label, predicted_score,"
                " comment, client, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (url, registered_domain, label, predicted_score, comment, client,
                 dt.datetime.now(dt.timezone.utc).isoformat()))
            return cur.rowcount == 1

    def pending(self, limit: int = 50) -> list[dict]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM feedback WHERE status='pending' ORDER BY id LIMIT ?",
                             (limit,)).fetchall()
        return [dict(r) for r in rows]

    def set_status(self, ids: list[int], status: str) -> int:
        if status not in ("approved", "rejected", "pending"):
            raise ValueError("bad status")
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._lock, self._conn() as c:
            cur = c.executemany("UPDATE feedback SET status=?, reviewed_at=? WHERE id=?",
                                [(status, now, i) for i in ids])
            return cur.rowcount

    def approved(self) -> list[dict]:
        with self._conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT url, label FROM feedback WHERE status='approved'").fetchall()]
