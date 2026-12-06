"""Authorized assessment orchestration with bounded, explicit coverage."""
from app.core.config import settings
from app.scanning.scope import ScanScope
from app.scanning.tls import scan_tls_posture
from app.scanning.ciphers import enumerate_tls12_ciphers
from app.scanning.http import scan_https_headers, scan_http_headers
from app.scanning.checks import tls_check_coverage

def scan_authorized_security(host: str, port: int = 443, scheme: str = "https") -> dict:
    scope = ScanScope.from_csv(settings.allowed_scan_targets, settings.allow_private_scan_targets)
    target = scope.authorize(host)
    if scheme == "https":
        tls = scan_tls_posture(target, port, timeout=2.0, allow_private_addresses=settings.allow_private_scan_targets)
        ciphers = enumerate_tls12_ciphers(target, port, timeout=0.5, allow_private_addresses=settings.allow_private_scan_targets, max_candidates=40)
        http = scan_https_headers(target, port, timeout=2.0, allow_private_addresses=settings.allow_private_scan_targets)
        findings = tls.get("findings", []) + http.get("findings", [])
        for cipher in ciphers.get("accepted", []):
            name = cipher["name"].upper()
            if any(marker in name for marker in ("RC4", "NULL", "EXPORT", "ANON", "ADH-", "AECDH-")):
                findings.append({"id": "tls-weak-cipher", "title": "Weak TLS cipher accepted: " + cipher["name"], "severity": "high", "confidence": "confirmed", "evidence": cipher, "description": "The endpoint completed a TLS 1.2 handshake while this weak cipher was the only configured cipher."})
            elif any(marker in name for marker in ("3DES", "CBC3", "DES-CBC")):
                findings.append({"id": "tls-legacy-cipher", "title": "Legacy TLS cipher accepted: " + cipher["name"], "severity": "medium", "confidence": "confirmed", "evidence": cipher, "description": "The endpoint completed a TLS 1.2 handshake using a legacy block cipher."})
        coverage = {"tls_protocol_negotiation": True, "tls12_cipher_probe": ciphers.get("tested_candidates", 0), "certificate_metadata": tls.get("certificate", {}), "http_security_headers": True}
        exploit_checks = tls_check_coverage()
    else:
        tls = {"skipped": True, "reason": "Target scheme is HTTP; no TLS service is assumed on this port."}
        ciphers = {"skipped": True, "reason": "Cipher enumeration requires HTTPS/TLS."}
        http = scan_http_headers(target, port, timeout=2.0, allow_private_addresses=settings.allow_private_scan_targets)
        findings = http.get("findings", [])
        coverage = {"tls_protocol_negotiation": False, "tls12_cipher_probe": 0, "certificate_metadata": {"retrieved": False}, "http_security_headers": True}
        exploit_checks = []
    return {"target": target, "port": port, "scheme": scheme, "tls": tls, "cipher_enumeration": ciphers, "http": http, "findings": findings, "coverage": coverage, "tls_exploit_checks": exploit_checks, "confidence_policy": "Findings require direct response evidence; heuristic exploitability claims are not emitted."}
