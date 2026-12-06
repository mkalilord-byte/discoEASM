from app.scanning.certificates import certificate_security_findings

def test_weak_rsa_key_is_a_confirmed_finding():
    info = {"certificates": [{
        "chain_index": 0,
        "sha256_fingerprint": "ab" * 32,
        "public_key_type": "RSA",
        "public_key_bits": 1024,
        "signature_hash": "sha256",
    }]}
    findings = certificate_security_findings(info)
    assert len(findings) == 1
    assert findings[0]["id"] == "tls-certificate-weak-public-key"
    assert findings[0]["confidence"] == "confirmed"
    assert findings[0]["evidence"]["public_key_bits"] == 1024

def test_sha1_certificate_signature_is_a_confirmed_finding():
    info = {"certificates": [{
        "chain_index": 0,
        "sha256_fingerprint": "cd" * 32,
        "public_key_type": "RSA",
        "public_key_bits": 2048,
        "signature_hash": "sha1",
    }]}
    findings = certificate_security_findings(info)
    assert len(findings) == 1
    assert findings[0]["id"] == "tls-certificate-weak-signature"
    assert findings[0]["confidence"] == "confirmed"

def test_modern_certificate_metadata_does_not_create_weakness_finding():
    info = {"certificates": [{
        "chain_index": 0,
        "sha256_fingerprint": "ef" * 32,
        "public_key_type": "RSA",
        "public_key_bits": 2048,
        "signature_hash": "sha256",
    }]}
    assert certificate_security_findings(info) == []
