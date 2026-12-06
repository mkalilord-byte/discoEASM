from app.scanning import post_quantum


def test_tls13_inventory_separates_groups_suites_and_signature_schemes(monkeypatch):
    monkeypatch.setattr(post_quantum.shutil, "which", lambda _: "/usr/bin/openssl")
    monkeypatch.setattr(
        post_quantum,
        "resolve_public_addresses",
        lambda *args: ["203.0.113.9"],
    )
    monkeypatch.setattr(
        post_quantum,
        "_runtime",
        lambda *args: {
            "version": "OpenSSL 3.5.0",
            "local_groups": list(post_quantum.TLS13_GROUPS),
            "local_signature_algorithms": list(post_quantum.TLS13_SIGNATURE_SCHEMES),
        },
    )

    def handshake(binary, host, address, port, timeout, option, candidate, trace=False):
        accepted = (
            (option == "-groups" and candidate == "X25519MLKEM768")
            or (option == "-ciphersuites" and candidate == "TLS_AES_128_GCM_SHA256")
            or (option == "-sigalgs" and candidate == "mldsa65")
        )
        return {
            "candidate": candidate,
            "status": "negotiated" if accepted else "inconclusive",
            "supported": True if accepted else None,
            "diagnostic": "CertificateVerify Signature Algorithm: mldsa65" if accepted and trace else None,
        }

    monkeypatch.setattr(post_quantum, "_handshake", handshake)
    result = post_quantum.probe_tls13_negotiation("example.test", 443)

    assert result["key_exchange"]["negotiated_candidates"] == ["X25519MLKEM768"]
    assert result["cipher_suites"]["negotiated_candidates"] == ["TLS_AES_128_GCM_SHA256"]
    assert result["signature_schemes"]["negotiated_candidates"] == ["mldsa65"]
    assert result["post_quantum_summary"]["hybrid_or_pq_key_exchange_observed"] is True
    assert result["post_quantum_summary"]["pq_signature_scheme_accepted"] is True


def test_tls13_probe_does_not_call_failed_candidates_unsupported(monkeypatch):
    monkeypatch.setattr(post_quantum.shutil, "which", lambda _: "/usr/bin/openssl")
    monkeypatch.setattr(post_quantum, "resolve_public_addresses", lambda *args: ["203.0.113.9"])
    monkeypatch.setattr(
        post_quantum,
        "_runtime",
        lambda *args: {
            "version": "OpenSSL 3.0.0",
            "local_groups": list(post_quantum.TLS13_GROUPS),
            "local_signature_algorithms": list(post_quantum.TLS13_SIGNATURE_SCHEMES),
        },
    )
    monkeypatch.setattr(
        post_quantum,
        "_handshake",
        lambda *args, **kwargs: {
            "candidate": args[6],
            "status": "inconclusive",
            "supported": None,
            "reason": "handshake_not_completed",
        },
    )
    result = post_quantum.probe_tls13_negotiation("example.test", 443)
    assert result["key_exchange"]["negotiated_candidates"] == []
    assert all(item["supported"] is None for item in result["key_exchange"]["results"])
    assert result["post_quantum_summary"]["overall"] == "no_positive_pqc_negotiation_evidence"


def test_unknown_certificate_signature_oid_does_not_crash_or_become_classical():
    result = post_quantum.assess_pq_readiness(
        {
            "supported_protocols": ["TLSv1.3"],
            "certificate": {
                "certificates": [{
                    "chain_index": 0,
                    "signature_oid": None,
                    "signature_hash": "unknown",
                    "public_key_type": "unknown",
                }]
            },
        },
        {"status": "inconclusive"},
    )
    assert result["certificate_signatures"]["verdict"] == "unknown"
    assert result["certificate_public_keys"]["verdict"] == "unknown"


def test_catalog_contains_standardized_hybrid_groups_and_pq_signature_candidates():
    assert "X25519MLKEM768" in post_quantum.TLS13_GROUPS
    assert "SecP256r1MLKEM768" in post_quantum.TLS13_GROUPS
    assert "SecP384r1MLKEM1024" in post_quantum.TLS13_GROUPS
    assert {"mldsa44", "mldsa65", "mldsa87"}.issubset(post_quantum.TLS13_SIGNATURE_SCHEMES)
    assert "slhdsa_sha2_256f" in post_quantum.TLS13_SIGNATURE_SCHEMES
    assert "TLS_AES_128_GCM_SHA256" in post_quantum.TLS13_CIPHER_SUITES
