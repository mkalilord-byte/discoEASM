from app.scanning.tls import _certificate_trust_findings


def test_hostname_mismatch_creates_confirmed_finding():
    findings = _certificate_trust_findings({
        "attempts": [{
            "address": "203.0.113.10",
            "status": "invalid",
            "verify_code": 62,
            "verify_message": "IP address mismatch",
        }]
    })
    assert len(findings) == 1
    assert findings[0]["id"] == "tls-certificate-hostname-mismatch"
    assert findings[0]["confidence"] == "confirmed"
    assert findings[0]["evidence"]["verify_code"] == 62


def test_network_failure_does_not_create_certificate_finding():
    findings = _certificate_trust_findings({
        "attempts": [{"address": "203.0.113.10", "status": "inconclusive", "error": "TimeoutError"}]
    })
    assert findings == []


def test_unknown_trust_failure_is_reported_as_untrusted_chain():
    findings = _certificate_trust_findings({
        "attempts": [{
            "address": "203.0.113.10",
            "status": "invalid",
            "verify_code": 20,
            "verify_message": "unable to get local issuer certificate",
        }]
    })
    assert findings[0]["id"] == "tls-certificate-chain-untrusted"
