from app.scanning.post_quantum import assess_pq_readiness, probe_pq_key_exchange

def test_pq_probe_success_is_positive_evidence(monkeypatch):
    class Completed:
        returncode = 0
        stdout = b""
        stderr = b"Protocol version: TLSv1.3\n"
    monkeypatch.setattr("app.scanning.post_quantum.shutil.which", lambda _: "/usr/bin/openssl")
    monkeypatch.setattr("app.scanning.post_quantum.resolve_public_addresses", lambda *a: ["203.0.113.8"])
    monkeypatch.setattr("app.scanning.post_quantum.subprocess.run", lambda *a, **k: Completed())
    result = probe_pq_key_exchange("example.test", 443)
    assert result["status"] == "supported"
    assert result["supported"] is True

def test_pq_probe_failure_is_inconclusive(monkeypatch):
    class Completed:
        returncode = 1
        stdout = b""
        stderr = b"handshake failure"
    monkeypatch.setattr("app.scanning.post_quantum.shutil.which", lambda _: "/usr/bin/openssl")
    monkeypatch.setattr("app.scanning.post_quantum.resolve_public_addresses", lambda *a: ["203.0.113.8"])
    monkeypatch.setattr("app.scanning.post_quantum.subprocess.run", lambda *a, **k: Completed())
    result = probe_pq_key_exchange("example.test", 443)
    assert result["status"] == "inconclusive"
    assert result["supported"] is None

def test_classical_certificate_is_inventory_not_quantum_vulnerability():
    tls = {
        "supported_protocols": ["TLSv1.3"],
        "certificate": {"certificates": [{
            "chain_index": 0, "sha256_fingerprint": "ab" * 32,
            "signature_oid": "1.2.840.113549.1.1.11",
            "signature_hash": "sha256", "public_key_type": "RSA",
        }]},
    }
    result = assess_pq_readiness(tls, {"status": "inconclusive", "group": "X25519MLKEM768"})
    assert result["certificate_signatures"]["verdict"] == "classical_signature_observed"
    assert result["key_exchange"]["verdict"] == "unknown"
    assert result["findings"][0]["id"] == "pqc-classical-certificate-signature"
