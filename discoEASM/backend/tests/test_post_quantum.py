from app.scanning.post_quantum import (
    assess_pq_readiness,
    probe_pq_key_exchange,
    probe_tls13_groups,
)


class Completed:
    def __init__(self, returncode=0, stdout=b"", stderr=b""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _mock_openssl(monkeypatch, handshake_result):
    monkeypatch.setattr("app.scanning.post_quantum.shutil.which", lambda _: "/usr/bin/openssl")
    monkeypatch.setattr(
        "app.scanning.post_quantum.resolve_public_addresses",
        lambda *args: ["203.0.113.8"],
    )

    def run(command, **kwargs):
        if command[1:3] == ["list", "-tls-groups"]:
            return Completed(0, b"X25519MLKEM768\nSecP256r1MLKEM768\n")
        if command[1] == "version":
            return Completed(0, b"OpenSSL 3.5.0\n")
        return handshake_result

    monkeypatch.setattr("app.scanning.post_quantum.subprocess.run", run)


def test_pq_probe_success_is_positive_evidence(monkeypatch):
    _mock_openssl(
        monkeypatch,
        Completed(0, b"", b"Protocol version: TLSv1.3\n"),
    )
    result = probe_pq_key_exchange("example.test", 443)
    assert result["status"] == "hybrid_group_supported"
    assert result["supported"] is True
    assert "X25519MLKEM768" in result["supported_groups"]


def test_pq_probe_failure_is_inconclusive(monkeypatch):
    _mock_openssl(monkeypatch, Completed(1, b"", b"handshake failure"))
    result = probe_pq_key_exchange("example.test", 443)
    assert result["status"] == "inconclusive"
    assert result["supported"] is None
    assert any(item["status"] == "inconclusive" for item in result["tested_groups"])
    assert not any(item["status"] == "supported" for item in result["tested_groups"])


def test_locally_unavailable_group_is_not_testable(monkeypatch):
    _mock_openssl(monkeypatch, Completed(1, b"", b"handshake failure"))
    result = probe_tls13_groups(
        "example.test", 443, groups=("SecP384r1MLKEM1024",)
    )
    assert result["status"] == "not_testable"
    assert result["tested_groups"][0]["reason"] == "group_not_available_in_local_openssl"


def test_invalid_group_name_is_rejected():
    import pytest
    with pytest.raises(ValueError):
        probe_tls13_groups("example.test", 443, groups=("-groups;bad",))


def test_classical_certificate_is_inventory_not_quantum_vulnerability():
    tls = {
        "supported_protocols": ["TLSv1.3"],
        "certificate": {"certificates": [{
            "chain_index": 0,
            "sha256_fingerprint": "ab" * 32,
            "signature_oid": "1.2.840.113549.1.1.11",
            "signature_hash": "sha256",
            "public_key_type": "RSA",
        }]},
    }
    result = assess_pq_readiness(
        tls, {"status": "inconclusive", "tested_groups": []}
    )
    assert result["certificate_signatures"]["verdict"] == "classical_signature_observed"
    assert result["key_exchange"]["verdict"] == "unknown"
    finding_ids = {item["id"] for item in result["findings"]}
    assert "pqc-classical-certificate-signature" in finding_ids
    assert "pqc-classical-certificate-public-key" in finding_ids


def test_unknown_certificate_signature_is_not_assumed_classical():
    tls = {
        "supported_protocols": [],
        "certificate": {"certificates": [{
            "chain_index": 0,
            "sha256_fingerprint": "cd" * 32,
            "signature_oid": "1.2.3.4.5.6",
            "signature_hash": "unknown",
            "public_key_type": "unknown",
        }]},
    }
    result = assess_pq_readiness(tls, {"status": "not_testable"})
    assert result["certificate_signatures"]["verdict"] == "unknown"
    assert result["certificate_public_keys"]["verdict"] == "unknown"
