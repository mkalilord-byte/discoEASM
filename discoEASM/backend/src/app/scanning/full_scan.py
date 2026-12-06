"""Authorized assessment orchestration with bounded, explicit coverage."""
from app.core.config import settings
from app.scanning.scope import ScanScope
from app.scanning.tls import scan_tls_posture
from app.scanning.ciphers import enumerate_tls12_ciphers
from app.scanning.http import scan_https_headers, scan_http_headers
from app.scanning.checks import tls_check_coverage
from app.scanning.post_quantum import probe_pq_key_exchange, probe_tls13_negotiation, assess_pq_readiness

def scan_authorized_security(host: str, port: int = 443, scheme: str = "https") -> dict:
    scope = ScanScope.from_csv(settings.allowed_scan_targets, settings.allow_private_scan_targets)
    target = scope.authorize(host)
    if scheme == "https":
        tls = scan_tls_posture(target, port, timeout=2.0, allow_private_addresses=settings.allow_private_scan_targets)
        ciphers = enumerate_tls12_ciphers(target, port, timeout=0.5, allow_private_addresses=settings.allow_private_scan_targets, max_candidates=40)
        http = scan_https_headers(target, port, timeout=2.0, allow_private_addresses=settings.allow_private_scan_targets)
        tls13_negotiation = probe_tls13_negotiation(target, port, timeout=2.0, allow_private_addresses=settings.allow_private_scan_targets)
        pq_groups = tls13_negotiation.get("key_exchange", {}).get("pq_hybrid_groups", [])
        group_results = tls13_negotiation.get("key_exchange", {}).get("results", [])
        pq_probe = {
            "status": "hybrid_group_supported" if pq_groups else (
                "not_testable" if group_results and all(item.get("status") == "not_testable" for item in group_results)
                else "inconclusive"
            ),
            "supported_groups": pq_groups,
            "tested_groups": group_results,
        }
        pq_readiness = assess_pq_readiness(tls, pq_probe)
        pq_readiness["tls13_negotiation"] = tls13_negotiation
        pq_readiness["negotiated_pqc_summary"] = tls13_negotiation.get("post_quantum_summary", {})
        findings = tls.get("findings", []) + http.get("findings", []) + pq_readiness.get("findings", [])
        for cipher in ciphers.get("accepted", []):
            name = cipher["name"].upper()
            if any(marker in name for marker in ("RC4", "NULL", "EXPORT", "ANON", "ADH-", "AECDH-")):
                findings.append({"id": "tls-weak-cipher", "title": "Weak TLS cipher accepted: " + cipher["name"], "severity": "high", "confidence": "confirmed", "evidence": cipher, "description": "The endpoint completed a TLS 1.2 handshake while this weak cipher was the only configured cipher."})
            elif any(marker in name for marker in ("3DES", "CBC3", "DES-CBC")):
                findings.append({"id": "tls-legacy-cipher", "title": "Legacy TLS cipher accepted: " + cipher["name"], "severity": "medium", "confidence": "confirmed", "evidence": cipher, "description": "The endpoint completed a TLS 1.2 handshake using a legacy block cipher."})
        coverage = {"tls_protocol_negotiation": True, "tls12_cipher_probe": ciphers.get("tested_candidates", 0), "certificate_metadata": tls.get("certificate", {}), "http_security_headers": True, "post_quantum_key_exchange": pq_readiness.get("key_exchange", {}), "post_quantum_certificate_signatures": pq_readiness.get("certificate_signatures", {}), "post_quantum_certificate_public_keys": pq_readiness.get("certificate_public_keys", {}), "tls13_key_exchange_matrix": tls13_negotiation.get("key_exchange", {}), "tls13_cipher_suite_matrix": tls13_negotiation.get("cipher_suites", {}), "tls13_signature_scheme_matrix": tls13_negotiation.get("signature_schemes", {})}
        exploit_checks = tls_check_coverage()
    else:
        tls = {"skipped": True, "reason": "Target scheme is HTTP; no TLS service is assumed on this port."}
        ciphers = {"skipped": True, "reason": "Cipher enumeration requires HTTPS/TLS."}
        http = scan_http_headers(target, port, timeout=2.0, allow_private_addresses=settings.allow_private_scan_targets)
        findings = http.get("findings", [])
        coverage = {"tls_protocol_negotiation": False, "tls12_cipher_probe": 0, "certificate_metadata": {"retrieved": False}, "http_security_headers": True, "post_quantum_key_exchange": {"verdict": "not_tested"}, "post_quantum_certificate_signatures": {"verdict": "not_tested"}, "post_quantum_certificate_public_keys": {"verdict": "not_tested"}}
        exploit_checks = []
        pq_probe = {"status": "not_tested", "reason": "plain_http_target"}
        tls13_negotiation = {"status": "not_tested", "reason": "plain_http_target"}
        pq_readiness = {"key_exchange": {"verdict": "not_tested"}, "certificate_signatures": {"verdict": "not_tested"}, "findings": [], "tls13_negotiation": tls13_negotiation}
    return {"target": target, "port": port, "scheme": scheme, "tls": tls, "cipher_enumeration": ciphers, "http": http, "post_quantum": pq_readiness, "post_quantum_probe": pq_probe, "tls13_negotiation": tls13_negotiation, "findings": findings, "coverage": coverage, "tls_exploit_checks": exploit_checks, "confidence_policy": "Findings require direct response evidence; heuristic exploitability claims are not emitted."}
