"""Evidence-based PQC readiness profiles for externally observable endpoints."""
from __future__ import annotations

from typing import Any


def _dimension(status: str, evidence: list[str], limitations: list[str] | None = None) -> dict[str, Any]:
    return {"status": status, "evidence": evidence, "limitations": limitations or []}


def build_readiness_profiles(scan: dict[str, Any]) -> dict[str, Any]:
    """Build conservative profiles; unknown evidence is never treated as a failure."""
    summary = scan.get("summary", {})
    pq = scan.get("post_quantum", {})
    matrix = scan.get("tls13_negotiation", {})
    kex = matrix.get("key_exchange", {})
    signature = matrix.get("signature_schemes", {})
    cert_signatures = pq.get("certificate_signatures", {})
    cert_keys = pq.get("certificate_public_keys", {})
    tls = scan.get("tls", {})
    certificates = tls.get("certificate", {}).get("certificates", [])

    groups = kex.get("pq_hybrid_groups", [])
    kex_results = kex.get("results", [])
    kex_unknown = any(item.get("status") in ("inconclusive", "not_testable") for item in kex_results)
    if groups:
        key_exchange = _dimension("confirmed", [f"TLS 1.3 group negotiated in an isolated handshake: {name}" for name in groups])
    else:
        key_exchange = _dimension("inconclusive" if kex_unknown else "not_observed", [
            "No positive PQC key-exchange evidence was observed."
        ], ["A failed candidate handshake is not proof of server-side absence."] if kex_unknown else [])

    pq_sigalgs = signature.get("pq_signature_schemes", [])
    sig_results = signature.get("results", [])
    sig_unknown = any(item.get("status") in ("inconclusive", "not_testable") for item in sig_results)
    if pq_sigalgs:
        signatures = _dimension("capability_observed", [
            f"TLS 1.3 handshake completed with PQ signature scheme offered alone: {name}"
            for name in pq_sigalgs
        ], ["This demonstrates endpoint compatibility for the tested handshake; it does not by itself prove that production clients select this scheme for every CertificateVerify operation."])
    else:
        signatures = _dimension("inconclusive" if sig_unknown else "not_observed", [
            "No positive PQ signature-scheme capability was observed."
        ], ["Candidate failures can reflect scanner OpenSSL/provider limitations or network behavior."] if sig_unknown else [])

    sig_verdict = cert_signatures.get("verdict", "unknown")
    if sig_verdict == "pq_signature_observed":
        pki_signature = _dimension("pqc_observed", [f"{cert_signatures.get('pq_signature_count', 0)} certificate(s) in the peer-presented chain use a recognized PQ signature OID."])
    elif sig_verdict == "mixed_pq_and_classical_observed":
        pki_signature = _dimension("mixed_observed", [
            f"{cert_signatures.get('pq_signature_count', 0)} PQ and "
            f"{cert_signatures.get('classical_signature_count', 0)} classical certificate signature(s) observed."
        ])
    elif sig_verdict == "classical_signature_observed":
        pki_signature = _dimension("classical_observed", [f"{cert_signatures.get('classical_signature_count', 0)} certificate(s) in the peer-presented chain use classical signatures."])
    else:
        pki_signature = _dimension("unknown", ["The peer-presented chain does not provide enough evidence to classify all certificate signatures."])

    key_verdict = cert_keys.get("verdict", "unknown")
    if key_verdict == "pq_public_key_observed":
        pki_keys = _dimension("pqc_observed", [f"{cert_keys.get('pq_key_count', 0)} PQ public key(s) observed in the peer-presented chain."])
    elif key_verdict == "mixed_pq_and_classical_observed":
        pki_keys = _dimension("mixed_observed", [
            f"{cert_keys.get('pq_key_count', 0)} PQ and "
            f"{cert_keys.get('classical_key_count', 0)} classical public key(s) observed in the peer-presented chain."
        ])
    elif key_verdict == "classical_public_key_observed":
        pki_keys = _dimension("classical_observed", [f"{cert_keys.get('classical_key_count', 0)} classical public key(s) observed in the peer-presented chain."])
    else:
        pki_keys = _dimension("unknown", ["Public-key algorithms in the peer-presented chain are not fully classifiable."])

    chain_source = tls.get("certificate", {}).get("chain_source", "unavailable")
    pki = _dimension(
        "chain_observed" if certificates else "unavailable",
        [f"Peer chain source: {chain_source}.", f"Certificates parsed: {len(certificates)}."],
        ["A peer may omit root/intermediate certificates; this is not a complete CA inventory."] if chain_source == "peer_leaf_only" else [],
    )
    agility = _dimension("not_assessed", [
        "Crypto agility cannot be established from a remote TLS handshake alone."
    ], ["Requires configuration, software, deployment and key-management evidence from the system owner."])

    dimensions = {
        "key_exchange": key_exchange,
        "signature_capability": signatures,
        "pki_certificate_signatures": pki_signature,
        "pki_public_keys": pki_keys,
        "pki_chain_visibility": pki,
        "crypto_agility": agility,
    }
    tls13 = bool(summary.get("tls13"))
    trusted = summary.get("certificate_trust") == "valid"
    strict_ready = (
        tls13 and trusted and groups and pq_sigalgs
        and sig_verdict == "pq_signature_observed"
        and key_verdict == "pq_public_key_observed"
    )
    if strict_ready:
        strict_status = "READY"
    elif tls13 and trusted and any((
        groups, pq_sigalgs,
        sig_verdict in ("pq_signature_observed", "mixed_pq_and_classical_observed"),
        key_verdict in ("pq_public_key_observed", "mixed_pq_and_classical_observed"),
    )):
        strict_status = "NEAR"
    else:
        strict_status = "FAR"

    return {
        "methodology": "external-evidence-v1",
        "profiles": {
            "external_endpoint": {
                "status": scan.get("verdict", "FAR").upper(),
                "description": "Conservative external endpoint posture based on TLS 1.3, trust validation and observed PQC signals.",
            },
            "strict_full_pqc": {
                "status": strict_status,
                "description": "Requires TLS 1.3, valid trust, PQ key exchange and signature capability, plus PQ certificate signatures and public keys in the presented chain.",
            },
        },
        "dimensions": dimensions,
        "cryptographic_inventory": {
            "certificate_chain": [
                {
                    "chain_index": cert.get("chain_index"),
                    "subject": cert.get("subject"),
                    "issuer": cert.get("issuer"),
                    "signature_oid": cert.get("signature_oid"),
                    "signature_hash": cert.get("signature_hash"),
                    "public_key_algorithm": cert.get("public_key_type"),
                    "public_key_bits": cert.get("public_key_bits"),
                    "public_key_curve": cert.get("public_key_curve"),
                    "public_key_oid": cert.get("public_key_oid"),
                }
                for cert in certificates
            ],
            "tls13_key_exchange_candidates": kex.get("results", []),
            "tls13_cipher_suite_candidates": matrix.get("cipher_suites", {}).get("results", []),
            "tls13_signature_scheme_candidates": sig_results,
            "inventory_scope": "Only the peer-presented certificate chain and active TLS 1.3 candidate handshakes are included.",
        },
        "interpretation": {
            "confirmed": "Positive protocol evidence observed in a completed handshake.",
            "capability_observed": "A compatible handshake completed when the candidate was offered alone; not a universal production-client guarantee.",
            "classical_observed": "Classical algorithm evidence was directly parsed from the peer-presented certificate chain.",
            "mixed_observed": "Both PQ and classical algorithms were directly observed in the peer-presented certificate chain.",
            "inconclusive": "The scanner could not establish support or absence.",
            "not_assessed": "The property cannot be inferred reliably from this remote assessment.",
        },
    }
