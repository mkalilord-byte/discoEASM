"""Conservative TLS posture checks; failed probes are inconclusive, not proof of absence."""
from __future__ import annotations
import ipaddress
import socket
import ssl
import re
import shutil
import subprocess
from datetime import datetime, timezone
from app.scanning.scope import resolve_public_addresses
from app.scanning.certificates import parse_certificate_chain, certificate_security_findings

TLS_VERSIONS = (("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)), ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)), ("TLSv1.2", getattr(ssl.TLSVersion, "TLSv1_2", None)), ("TLSv1.3", getattr(ssl.TLSVersion, "TLSv1_3", None)))

def _context(version: ssl.TLSVersion) -> ssl.SSLContext:
    # Verification is disabled only for capability probing. Trust validation is separate.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = version
    context.maximum_version = version
    return context

def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

def _openssl_peer_chain(host: str, address: str, port: int, timeout: float) -> list[bytes]:
    """Fetch the peer-presented PEM chain while pinning OpenSSL to a resolved IP."""
    binary = shutil.which("openssl")
    if not binary:
        return []
    endpoint = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
    command = [binary, "s_client", "-connect", endpoint, "-showcerts"]
    if not _is_ip(host):
        command.extend(["-servername", host])
    try:
        result = subprocess.run(
            command, input=b"", capture_output=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    output = result.stdout + b"\\n" + result.stderr
    pem_blocks = re.findall(
        rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        output,
        flags=re.DOTALL,
    )
    chain = []
    for pem in pem_blocks:
        try:
            chain.append(ssl.PEM_cert_to_DER_cert(pem.decode("ascii")))
        except (UnicodeDecodeError, ValueError):
            return []
    return chain


def scan_tls_posture(host: str, port: int, timeout: float = 4.0, allow_private_addresses: bool = False, max_addresses: int | None = None) -> dict:
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    if not 0.2 <= timeout <= 15:
        raise ValueError("Timeout must be between 0.2 and 15 seconds")
    addresses = (
        resolve_public_addresses(host, allow_private_addresses)
        if max_addresses is None
        else resolve_public_addresses(host, allow_private_addresses, max_addresses=max_addresses)
    )
    if max_addresses is not None:
        addresses = addresses[:2]
    protocols, errors, certificate, certificate_chain, negotiated = [], [], None, [], None
    chain_fallback_used = False
    for label, version in TLS_VERSIONS:
        if version is None:
            protocols.append({"version": label, "supported": None, "status": "not_testable", "reason": "unsupported_by_scanner_runtime"})
            continue
        success = None
        version_errors = []
        for address in addresses:
            raw = None
            try:
                raw = socket.create_connection((address, port), timeout=timeout)
                raw.settimeout(timeout)
                tls = _context(version).wrap_socket(raw, server_hostname=None if _is_ip(host) else host)
                with tls:
                    cipher = tls.cipher() or (None, None, None)
                    success = {"version": label, "supported": True, "status": "negotiated", "negotiated_version": tls.version(), "cipher": cipher[0], "bits": cipher[2]}
                    if certificate is None:
                        certificate = tls.getpeercert(binary_form=True)
                        chain_getter = getattr(tls, "get_unverified_chain", None)
                        if callable(chain_getter):
                            for cert in chain_getter():
                                try:
                                    raw_cert = cert.public_bytes()
                                    if isinstance(raw_cert, str):
                                        raw_cert = ssl.PEM_cert_to_DER_cert(raw_cert)
                                    elif raw_cert.startswith(b"-----BEGIN"):
                                        raw_cert = ssl.PEM_cert_to_DER_cert(raw_cert.decode("ascii"))
                                    certificate_chain.append(raw_cert)
                                except (TypeError, ValueError, AttributeError):
                                    certificate_chain = []
                                    break
                        if not certificate_chain and certificate:
                            certificate_chain = [certificate]
                    break
            except (OSError, ssl.SSLError, ValueError) as exc:
                error = {"protocol": label, "address": address, "error": type(exc).__name__}
                errors.append(error)
                version_errors.append(error)
                if raw is not None:
                    raw.close()
        if success:
            protocols.append(success)
            if negotiated is None or label in ("TLSv1.2", "TLSv1.3"):
                negotiated = success
        else:
            # A failed handshake cannot distinguish disabled protocol from network,
            # cipher-policy, middlebox, or server-side negotiation failures.
            protocols.append({"version": label, "supported": None, "status": "inconclusive", "reason": "handshake_failed", "probe_errors": version_errors})
    # Python/OpenSSL builds that expose only the leaf through SSLSocket can
    # retrieve the peer's presented chain with s_client. The second connection
    # is pinned to a previously validated address and accepted only if its leaf
    # is byte-identical to the certificate from the primary TLS probe.
    if certificate and len(certificate_chain) <= 1:
        for address in (addresses[:2] if max_addresses is not None else addresses[:4]):
            candidate_chain = _openssl_peer_chain(
                host, address, port, timeout=min(timeout, 3.0)
            )
            if len(candidate_chain) > 1 and candidate_chain[0] == certificate:
                certificate_chain = candidate_chain
                chain_fallback_used = True
                break

    supported = [item["version"] for item in protocols if item.get("supported") is True]
    findings = []
    for old in ("TLSv1.0", "TLSv1.1"):
        if old in supported:
            findings.append({"id": "tls-obsolete-protocol", "title": f"{old} enabled", "severity": "medium", "confidence": "confirmed", "evidence": {"protocol": old}, "description": "The endpoint completed a handshake using a deprecated TLS protocol."})
    trust = validate_certificate_trust(host, port, addresses, timeout=timeout)
    findings.extend(_certificate_trust_findings(trust))
    cert_info = {
        "retrieved": certificate is not None,
        "trust_validation": trust.get("status"),
        "chain_retrieval_method": (
            "openssl_s_client_pinned_fallback" if chain_fallback_used
            else "python_ssl_peer_chain" if len(certificate_chain) > 1
            else "leaf_only_or_chain_unavailable"
        ),
    }
    if certificate_chain:
        try:
            cert_info.update(parse_certificate_chain(certificate_chain))
            findings.extend(certificate_security_findings(cert_info))
            for cert in cert_info.get("certificates", []):
                if cert.get("expired"):
                    findings.append({"id": "tls-certificate-expired", "title": "TLS certificate expired", "severity": "high", "confidence": "confirmed", "evidence": {"not_after": cert["not_after"], "sha256_fingerprint": cert["sha256_fingerprint"]}, "description": "The presented certificate is past its validity end date."})
                if cert.get("not_yet_valid"):
                    findings.append({"id": "tls-certificate-not-yet-valid", "title": "TLS certificate is not yet valid", "severity": "medium", "confidence": "confirmed", "evidence": {"not_before": cert["not_before"], "sha256_fingerprint": cert["sha256_fingerprint"]}, "description": "The presented certificate validity period has not started."})
        except (ValueError, TypeError):
            cert_info["metadata_parse_error"] = True
    if certificate:
        try:
            cert_info["pem_available"] = bool(ssl.DER_cert_to_PEM_cert(certificate))
        except (ValueError, TypeError):
            cert_info["pem_available"] = False
    return {"host": host, "port": port, "resolved_addresses": addresses, "protocols": protocols, "supported_protocols": supported, "negotiated": negotiated, "certificate": cert_info, "certificate_trust": trust, "findings": findings, "probe_errors": errors, "scanned_at": datetime.now(timezone.utc).isoformat(), "limitations": ["A failed protocol handshake is inconclusive and is not reported as proof that the protocol is disabled.", "Cipher-suite enumeration is provided by a separate bounded TLS 1.2 probe.", "The peer-presented chain is retrieved from Python SSL or a pinned OpenSSL fallback; omitted roots/intermediates cannot be reconstructed. Trust validation is separate.", "No CVE-level exploitability is inferred from protocol or cipher metadata."]}


def validate_certificate_trust(host: str, port: int, addresses: list[str], timeout: float = 4.0) -> dict:
    """Validate hostname and certificate chain using the scanner OS trust store."""
    attempts = []
    for address in addresses:
        raw = None
        try:
            context = ssl.create_default_context()
            raw = socket.create_connection((address, port), timeout=timeout)
            raw.settimeout(timeout)
            with context.wrap_socket(raw, server_hostname=host) as tls:
                attempts.append({"address": address, "status": "valid", "protocol": tls.version(), "cipher": (tls.cipher() or (None,))[0]})
        except ssl.SSLCertVerificationError as exc:
            attempts.append({"address": address, "status": "invalid", "verify_code": getattr(exc, "verify_code", None), "verify_message": getattr(exc, "verify_message", str(exc))[:500]})
            if raw is not None:
                raw.close()
        except (OSError, ssl.SSLError, ValueError) as exc:
            attempts.append({"address": address, "status": "inconclusive", "error": type(exc).__name__})
            if raw is not None:
                raw.close()
    statuses = {item["status"] for item in attempts}
    if "valid" in statuses and "invalid" not in statuses:
        overall = "valid"
    elif "invalid" in statuses:
        overall = "invalid_observed"
    elif statuses == {"inconclusive"}:
        overall = "inconclusive"
    else:
        overall = "not_tested"
    return {"status": overall, "trust_store": "scanner_operating_system_default", "hostname_checked": host, "attempts": attempts, "limitations": ["Validation reflects the trust store installed in the scanner container at scan time.", "Different clients, trust stores, TLS interception proxies or load-balancer nodes may produce different results."]}


def _certificate_trust_findings(trust: dict) -> list[dict]:
    findings = []
    for attempt in trust.get("attempts", []):
        if attempt.get("status") != "invalid":
            continue
        code = attempt.get("verify_code")
        message = attempt.get("verify_message", "Certificate verification failed")
        if code == 10:
            finding_id, title, severity = "tls-certificate-expired-trust", "TLS certificate expired during trust validation", "high"
        elif code == 9:
            finding_id, title, severity = "tls-certificate-not-yet-valid-trust", "TLS certificate is not yet valid during trust validation", "medium"
        elif code == 62:
            finding_id, title, severity = "tls-certificate-hostname-mismatch", "TLS certificate hostname mismatch", "high"
        else:
            finding_id, title, severity = "tls-certificate-chain-untrusted", "TLS certificate chain is not trusted by the scanner", "medium"
        findings.append({"id": finding_id, "title": title, "severity": severity, "confidence": "confirmed", "evidence": {"address": attempt.get("address"), "verify_code": code, "verify_message": message}, "description": "The scanner's configured system trust store rejected the presented TLS certificate for the requested hostname."})
    return findings

def scan_authorized_tls(host: str, port: int, timeout: float = 4.0) -> dict:
    """Run a TLS probe only after explicit configured-scope authorization."""
    from app.core.config import settings
    from app.scanning.scope import ScanScope

    scope = ScanScope.from_csv(
        settings.allowed_scan_targets,
        allow_private_addresses=settings.allow_private_scan_targets,
    )
    authorized_host = scope.authorize(host)
    return scan_tls_posture(
        authorized_host,
        port,
        timeout=timeout,
        allow_private_addresses=settings.allow_private_scan_targets,
    )
