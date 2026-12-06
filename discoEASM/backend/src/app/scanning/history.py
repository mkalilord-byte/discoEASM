"""Compare completed scans for the same asset without treating missing evidence as remediation."""

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "informational": 0}


def _finding_map(result: dict) -> dict[str, dict]:
    rows = result.get("findings")
    mapped = {}
    for item in rows:
        if not isinstance(item, dict):
            continue
        key = str(item.get("id") or item.get("finding_key") or item.get("title") or "")
        if key:
            mapped[key] = item
    return mapped


def compare_scan_results(previous: dict | None, current: dict | None) -> dict:
    """Compare two complete result payloads; missing evidence is never treated as remediation."""
    empty = {
        "trend": "not_comparable", "previous_findings": None, "current_findings": None,
        "resolved": [], "introduced": [], "severity_improved": [], "severity_worsened": [],
        "resolved_count": 0, "introduced_count": 0,
    }
    if not isinstance(previous, dict) or not isinstance(current, dict):
        return empty
    if not isinstance(previous.get("findings"), list) or not isinstance(current.get("findings"), list):
        return empty
    before = _finding_map(previous)
    after = _finding_map(current)
    resolved = sorted(set(before) - set(after))
    introduced = sorted(set(after) - set(before))
    persistent = sorted(set(before) & set(after))
    severity_improved = []
    severity_worsened = []
    for key in persistent:
        old = SEVERITY_ORDER.get(str(before[key].get("severity", "")).lower())
        new = SEVERITY_ORDER.get(str(after[key].get("severity", "")).lower())
        if old is not None and new is not None:
            if new < old:
                severity_improved.append(key)
            elif new > old:
                severity_worsened.append(key)
    improved_count = len(resolved) + len(severity_improved)
    worsened_count = len(introduced) + len(severity_worsened)
    if improved_count and worsened_count:
        trend = "mixed"
    elif improved_count:
        trend = "improved"
    elif worsened_count:
        trend = "worsened"
    else:
        trend = "unchanged"
    return {
        "trend": trend,
        "previous_findings": len(before),
        "current_findings": len(after),
        "resolved": resolved,
        "introduced": introduced,
        "severity_improved": severity_improved,
        "severity_worsened": severity_worsened,
        "resolved_count": len(resolved),
        "introduced_count": len(introduced),
    }
