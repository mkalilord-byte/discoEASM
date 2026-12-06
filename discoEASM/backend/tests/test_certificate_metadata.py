from app.scanning.certificates import parse_certificate_chain

def test_empty_chain_is_explicitly_unavailable():
    result = parse_certificate_chain([])
    assert result["chain_cert_count"] == 0
    assert result["trust_validation"] == "not_performed"
