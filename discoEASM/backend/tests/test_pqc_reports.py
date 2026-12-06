from app.reports.pqc import build_pqc_csv, build_pqc_pdf, build_pqc_xlsx


SAMPLE = {
    "post_quantum": {
        "tls13_observed": True,
        "key_exchange": {"verdict": "hybrid_pq_supported", "supported_groups": ["X25519MLKEM768"]},
        "certificate_signatures": {
            "verdict": "classical_signature_observed",
            "pq_signature_count": 0,
            "classical_signature_count": 1,
            "unknown_signature_count": 0,
            "certificates": [{
                "chain_index": 0,
                "fingerprint_sha256": "abc123",
                "certificate_signature_algorithm": "sha256",
                "signature_oid": "1.2.840.113549.1.1.11",
                "public_key_algorithm": "RSA",
                "public_key_oid": "1.2.840.113549.1.1.1",
            }],
        },
        "certificate_public_keys": {
            "verdict": "classical_public_key_observed",
            "pq_key_count": 0,
            "classical_key_count": 1,
            "unknown_key_count": 0,
        },
        "limitations": ["Only the chain exposed by the peer is inventoried."],
    },
    "tls13_negotiation": {
        "post_quantum_summary": {
            "pq_key_exchange_groups": ["X25519MLKEM768"],
            "pq_signature_scheme_accepted": False,
        },
        "key_exchange": {
            "results": [{
                "candidate": "X25519MLKEM768",
                "status": "negotiated",
                "supported": True,
                "evidence": "successful_tls13_single_candidate_handshake",
            }],
            "confirmed_count": 1,
            "inconclusive_count": 0,
            "not_testable_count": 0,
        },
        "cipher_suites": {"results": [], "confirmed_count": 0, "inconclusive_count": 0, "not_testable_count": 0},
        "signature_schemes": {"results": [], "confirmed_count": 0, "inconclusive_count": 0, "not_testable_count": 0},
        "limitations": ["A failed probe cannot prove absence."],
    },
}


def test_pqc_report_builders_emit_expected_formats():
    pdf = build_pqc_pdf(SAMPLE, 17, "https://example.test:443")
    csv_data = build_pqc_csv(SAMPLE, 17, "https://example.test:443")
    xlsx = build_pqc_xlsx(SAMPLE, 17, "https://example.test:443")

    assert pdf.startswith(b"%PDF-")
    assert b"discoeasm-pqc" not in csv_data
    assert b"X25519MLKEM768" in csv_data
    assert xlsx.startswith(b"PK")
    assert len(pdf) > 500
    assert len(xlsx) > 500


def test_pqc_csv_preserves_inconclusive_and_not_testable_statuses():
    data = {
        **SAMPLE,
        "tls13_negotiation": {
            **SAMPLE["tls13_negotiation"],
            "signature_schemes": {
                "results": [
                    {"candidate": "mldsa65", "status": "inconclusive", "supported": None, "reason": "handshake_not_completed"},
                    {"candidate": "slhdsa_sha2_256f", "status": "not_testable", "supported": None, "reason": "unsupported_by_scanner"},
                ],
                "confirmed_count": 0,
                "inconclusive_count": 1,
                "not_testable_count": 1,
            },
        },
    }
    output = build_pqc_csv(data, 18, "https://example.test:443").decode("utf-8-sig")
    assert "inconclusive" in output
    assert "not_testable" in output
    assert "unsupported_by_scanner" in output
