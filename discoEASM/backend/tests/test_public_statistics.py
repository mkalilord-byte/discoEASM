from __future__ import annotations

import json

from app.scanning.public_statistics import public_statistics, record_scan


def test_public_statistics_are_aggregate_only_and_count_real_events(monkeypatch, tmp_path):
    monkeypatch.setenv("PQC_STATS_DB_PATH", str(tmp_path / "stats.sqlite3"))

    for _ in range(4):
        record_scan(outcome="started")

    record_scan(outcome="completed", verdict="ready", duration_ms=1200)
    record_scan(outcome="completed", verdict="near", duration_ms=800)
    record_scan(outcome="completed", verdict="far", duration_ms=2000)
    record_scan(outcome="failed")

    result = public_statistics()
    totals = result["totals"]

    assert totals == {
        "attempts": 4,
        "completed": 3,
        "failed": 1,
        "ready": 1,
        "near": 1,
        "far": 1,
        "completion_rate_percent": 75.0,
        "average_scan_duration_ms": 1333,
    }
    assert len(result["daily"]) == 1
    assert result["daily"][0]["completed"] == 3
    assert result["privacy"] == {
        "stores_target_or_ip": False,
        "uses_analytics_cookies": False,
        "individual_scan_history": False,
    }
    serialized = json.dumps(result).lower()
    assert "hostname" not in serialized
    assert "target" not in serialized
    assert "ip_address" not in serialized
