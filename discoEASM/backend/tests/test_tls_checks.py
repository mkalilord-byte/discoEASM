from app.scanning.checks import tls_check_coverage

def test_legacy_exploit_names_are_not_reported_as_findings():
    results = tls_check_coverage()
    assert results
    assert all(item["status"] == "not_tested" and item["finding"] is None for item in results)
