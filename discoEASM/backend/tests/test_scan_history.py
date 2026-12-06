from app.scanning.history import compare_scan_results


def finding(key, severity="medium"):
    return {"id": key, "title": key, "severity": severity, "confidence": "confirmed"}


def test_missing_evidence_is_not_comparable():
    assert compare_scan_results(None, {"findings": []})["trend"] == "not_comparable"
    assert compare_scan_results({"findings": []}, {"other": []})["trend"] == "not_comparable"


def test_empty_findings_are_unchanged_when_both_scans_are_comparable():
    result = compare_scan_results({"findings": []}, {"findings": []})
    assert result["trend"] == "unchanged"


def test_resolved_finding_means_improved():
    result = compare_scan_results({"findings": [finding("a")]}, {"findings": []})
    assert result["trend"] == "improved"
    assert result["resolved"] == ["a"]
    assert result["resolved_count"] == 1


def test_new_finding_means_worsened():
    result = compare_scan_results({"findings": []}, {"findings": [finding("b")]})
    assert result["trend"] == "worsened"
    assert result["introduced"] == ["b"]


def test_severity_change_and_mixed_trend():
    improved = compare_scan_results({"findings": [finding("a", "high")]}, {"findings": [finding("a", "low")]})
    assert improved["trend"] == "improved"
    worsened = compare_scan_results({"findings": [finding("a", "low")]}, {"findings": [finding("a", "critical")]})
    assert worsened["trend"] == "worsened"
    mixed = compare_scan_results({"findings": [finding("a")]}, {"findings": [finding("b")]})
    assert mixed["trend"] == "mixed"


def test_unchanged_findings():
    result = compare_scan_results({"findings": [finding("a")]}, {"findings": [finding("a")]})
    assert result["trend"] == "unchanged"
