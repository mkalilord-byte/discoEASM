"""Privacy-preserving aggregate statistics for the public PQC portal.

Only daily counters, verdict totals and duration sums are stored. Targets, IP
addresses, request bodies, user agents and individual scan records are never
persisted. Set PQC_STATS_DB_PATH to a persistent volume path in production.
"""
from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = "/data/pqc-portal-stats.sqlite3"
RETENTION_DAYS = 400


def _connect() -> sqlite3.Connection:
    path = Path(os.environ.get("PQC_STATS_DB_PATH", DEFAULT_DB_PATH))
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS pqc_daily_stats (
            day TEXT PRIMARY KEY,
            attempts INTEGER NOT NULL DEFAULT 0,
            completed INTEGER NOT NULL DEFAULT 0,
            failed INTEGER NOT NULL DEFAULT 0,
            ready INTEGER NOT NULL DEFAULT 0,
            near INTEGER NOT NULL DEFAULT 0,
            far INTEGER NOT NULL DEFAULT 0,
            duration_total_ms INTEGER NOT NULL DEFAULT 0,
            duration_samples INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        )
    """)
    return conn


def record_scan(*, outcome: str, verdict: str | None = None, duration_ms: int = 0) -> None:
    """Atomically update daily aggregates; deliberately accepts no target data."""
    now = datetime.now(timezone.utc)
    day = now.date().isoformat()
    attempts = 1 if outcome == "started" else 0
    completed = 1 if outcome == "completed" else 0
    failed = 1 if outcome == "failed" else 0
    ready = 1 if verdict == "ready" else 0
    near = 1 if verdict == "near" else 0
    far = 1 if verdict == "far" else 0
    duration = max(0, int(duration_ms)) if completed else 0
    with _connect() as conn:
        conn.execute("""
            INSERT INTO pqc_daily_stats
              (day, attempts, completed, failed, ready, near, far,
               duration_total_ms, duration_samples, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(day) DO UPDATE SET
              attempts = attempts + excluded.attempts,
              completed = completed + excluded.completed,
              failed = failed + excluded.failed,
              ready = ready + excluded.ready,
              near = near + excluded.near,
              far = far + excluded.far,
              duration_total_ms = duration_total_ms + excluded.duration_total_ms,
              duration_samples = duration_samples + excluded.duration_samples,
              updated_at = excluded.updated_at
        """, (day, attempts, completed, failed, ready, near, far, duration,
              completed, now.isoformat()))
        conn.execute(
            "DELETE FROM pqc_daily_stats WHERE day < date('now', ?)",
            (f"-{RETENTION_DAYS} days",),
        )


def public_statistics() -> dict[str, Any]:
    """Return totals and a 30-day trend without exposing per-scan information."""
    with _connect() as conn:
        totals = conn.execute("""
            SELECT COALESCE(SUM(attempts), 0) AS attempts,
                   COALESCE(SUM(completed), 0) AS completed,
                   COALESCE(SUM(failed), 0) AS failed,
                   COALESCE(SUM(ready), 0) AS ready,
                   COALESCE(SUM(near), 0) AS near,
                   COALESCE(SUM(far), 0) AS far,
                   COALESCE(SUM(duration_total_ms), 0) AS duration_total_ms,
                   COALESCE(SUM(duration_samples), 0) AS duration_samples,
                   MAX(updated_at) AS updated_at
            FROM pqc_daily_stats
        """).fetchone()
        trend = conn.execute("""
            SELECT day, completed, ready, near, far
            FROM pqc_daily_stats
            WHERE day >= date('now', '-29 days')
            ORDER BY day ASC
        """).fetchall()

    completed = int(totals["completed"])
    samples = int(totals["duration_samples"])
    return {
        "collection_status": "collecting",
        "period": "since_statistics_collection_enabled",
        "totals": {
            "attempts": int(totals["attempts"]),
            "completed": completed,
            "failed": int(totals["failed"]),
            "ready": int(totals["ready"]),
            "near": int(totals["near"]),
            "far": int(totals["far"]),
            "completion_rate_percent": round(completed * 100 / int(totals["attempts"]), 1)
                if int(totals["attempts"]) else None,
            "average_scan_duration_ms": round(int(totals["duration_total_ms"]) / samples)
                if samples else None,
        },
        "daily": [dict(row) for row in trend],
        "updated_at": totals["updated_at"],
        "retention_days": RETENTION_DAYS,
        "privacy": {
            "stores_target_or_ip": False,
            "uses_analytics_cookies": False,
            "individual_scan_history": False,
        },
    }
