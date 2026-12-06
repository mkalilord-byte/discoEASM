"""Authorized assessment orchestration with bounded, explicit coverage."""
from app.core.config import settings
from app.scanning.scope import ScanScope
from app.scanning.tls import scan_tls_posture
from app.scanning.ciphers import enumerate_tls12_ciphers
from app.scanning.http import scan_https_headers
from app.scanning.checks import tls_check_coverage

def scan_authorized_security(host: str, port: int = 443, scheme: str = "https") -> dict:
    scope = ScanScope.from_csv(settings.allowed_scan_targets, settings.allow_private_scan_targets)
    target = scope.authorize(host)
    tls = scan_tls_posture(target, port, timeout=4.0, allow_private_addresses=settings.allow_private_scan_targets)
    ciphers = enumerate_tls12_ciphers(target, port, timeout=1.0, allow_private_addresses=settings.allow_private_scan_targets, max_candidates=24)
    http = scan_https_headers(target, port, timeout=4.0, allow_private_addresses=settings.allow_private_scan_targets) if scheme == "https" else {"skipped": True, "reason": "HTTP probe currently supports HTTPS only"}
    findings = tls.get("findings", []) + http.get("findings", [])
    return {"target": target, "port": port, "scheme": scheme, "tls": tls, "cipher_enumeration": ciphers, "http": http, "findings": findings, "coverage": {"tls_protocol_negotiation": True, "tls12_cipher_probe": ciphers.get("tested_candidates", 0), "certificate_metadata": tls.get("certificate", {}), "http_security_headers": scheme == "https"}, "tls_exploit_checks": tls_check_coverage(), "confidence_policy": "Findings require direct response evidence; heuristic exploitability claims are not emitted."}
