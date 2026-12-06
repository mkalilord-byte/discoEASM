"""Post-quantum readiness probes and evidence-based inventory.

A successful TLS 1.3 handshake with only X25519MLKEM768 offered is positive
evidence of hybrid key-exchange support. A failed handshake is inconclusive:
it may be caused by client OpenSSL capability, middleboxes, policy or server
configuration. Never turn a failed probe into a confirmed absence.
"""
from __future__ import annotations

import ipaddress
import shutil
import subprocess

from app.scanning.scope import resolve_public_addresses

PQ_GROUP = "X25519MLKEM768"
PQ_SIGNATURE_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}


def _connect_address(address: str, port: int) -> str:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError as exc:
        raise ValueError("Probe destination must be a resolved IP address") from exc
    return f"[{address}]:{port}" if ip.version == 6 else f"{address}:{port}"


def probe_pq_key_exchange(
    host: str,
    port: int,
    timeout: float = 5.0,
    allow_private_addresses: bool = False,
    openssl_binary: str | None = None,
) -> dict:
    """Probe hybrid ML-KEM key exchange using an isolated TLS 1.3 group offer."""
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    if not 0.2 <= timeout <= 10:
        raise ValueError("Timeout must be between 0.2 and 10 seconds")
    binary = openssl_binary or shutil.which("openssl")
    if not binary:
        return {
            "group": PQ_GROUP,
            "status": "not_testable",
            "supported": None,
            "reason": "openssl_cli_unavailable",
        }

    addresses = resolve_public_addresses(host, allow_private_addresses)
    attempts = []
    for address in addresses:
        command = [
            binary, "s_client",
            "-connect", _connect_address(address, port),
            "-tls1_3",
            "-groups", PQ_GROUP,
            "-brief",
            "-no_ign_eof",
        ]
        if not _is_ip_literal(host):
            command.extend(["-servername", host])
        try:
            completed = subprocess.run(
                command,
                input=b"",
                capture_output=True,
                timeout=timeout,
                check=False,
            )
            output = (completed.stdout + b"\n" + completed.stderr).decode(
                "utf-8", errors="replace"
            )
            # With exactly one supported group configured, a completed TLS 1.3
            # handshake is positive evidence that this group was negotiated.
            success = (
                completed.returncode == 0
                and "Protocol version: TLSv1.3" in output
            )
            attempts.append({
                "address": address,
                "returncode": completed.returncode,
                "handshake_completed": success,
            })
            if success:
                return {
                    "group": PQ_GROUP,
                    "status": "supported",
                    "supported": True,
                    "protocol": "TLSv1.3",
                    "evidence": "successful_tls13_handshake_with_only_configured_group",
                    "attempts": attempts,
                    "limitations": [
                        "The probe demonstrates support for this hybrid group on the tested endpoint and address only.",
                        "It does not prove that all clients, nodes behind a load balancer, or other TLS services use the group.",
                    ],
                }
        except subprocess.TimeoutExpired:
            attempts.append({"address": address, "error": "timeout"})
        except OSError as exc:
            attempts.append({"address": address, "error": type(exc).__name__})

    return {
        "group": PQ_GROUP,
        "status": "inconclusive",
        "supported": None,
        "reason": "no_successful_handshake",
        "attempts": attempts,
        "limitations": [
            "Failure does not prove that the endpoint lacks post-quantum key exchange.",
            "The local OpenSSL build, server policy, middleboxes, certificate authentication and network conditions can prevent a handshake.",
        ],
    }


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def assess_pq_readiness(tls_result: dict, pq_probe: dict) -> dict:
    """Summarize observed PQ posture without converting unknowns into failures."""
    protocols = tls_result.get("supported_protocols", [])
    certificates = tls_result.get("certificate", {}).get("certificates", [])
    key_exchange_status = pq_probe.get("status", "not_tested")

    cert_inventory = []
    classical_signature_certs = []
    pq_signature_certs = []
    unknown_signature_certs = []
    for cert in certificates:
        oid = cert.get("signature_oid")
        signature = PQ_SIGNATURE_OIDS.get(oid)
        item = {
            "chain_index": cert.get("chain_index"),
            "fingerprint_sha256": cert.get("sha256_fingerprint"),
            "signature_oid": oid,
            "signature_algorithm": signature or cert.get("signature_hash", "unknown"),
            "public_key_type": cert.get("public_key_type", "unknown"),
        }
        cert_inventory.append(item)
        if signature:
            pq_signature_certs.append(item)
        elif oid:
            classical_signature_certs.append(item)
        else:
            unknown_signature_certs.append(item)

    if key_exchange_status == "supported":
        key_exchange_verdict = "hybrid_pq_supported"
    elif key_exchange_status == "inconclusive":
        key_exchange_verdict = "unknown"
    else:
        key_exchange_verdict = "not_tested"

    if pq_signature_certs and not classical_signature_certs and not unknown_signature_certs:
        signature_verdict = "pq_signature_observed"
    elif classical_signature_certs:
        signature_verdict = "classical_signature_observed"
    elif unknown_signature_certs:
        signature_verdict = "unknown"
    else:
        signature_verdict = "not_observed"

    findings = []
    if key_exchange_status == "supported":
        findings.append({
            "id": "pqc-hybrid-key-exchange-supported",
            "title": "Hybrid post-quantum TLS key exchange supported",
            "severity": "info",
            "confidence": "confirmed",
            "evidence": {
                "group": pq_probe["group"],
                "protocol": pq_probe.get("protocol"),
                "probe": pq_probe.get("evidence"),
            },
            "description": "A TLS 1.3 handshake completed while only the configured hybrid post-quantum key-exchange group was offered.",
        })
    if classical_signature_certs:
        findings.append({
            "id": "pqc-classical-certificate-signature",
            "title": "Classical certificate signature observed",
            "severity": "info",
            "confidence": "confirmed",
            "evidence": {"certificates": classical_signature_certs},
            "description": "The presented certificate chain contains a classical public-key signature algorithm. This is quantum-vulnerable in the long term, but is not by itself a present-day cryptographic break.",
        })

    return {
        "standard_reference": {
            "key_encapsulation": "NIST FIPS 203 (ML-KEM)",
            "digital_signatures": [
                "NIST FIPS 204 (ML-DSA)",
                "NIST FIPS 205 (SLH-DSA)",
            ],
        },
        "tls13_observed": "TLSv1.3" in protocols,
        "key_exchange": {
            "group": PQ_GROUP,
            "verdict": key_exchange_verdict,
            "probe_status": key_exchange_status,
            "evidence": pq_probe.get("evidence"),
            "attempts": pq_probe.get("attempts", []),
        },
        "certificate_signatures": {
            "verdict": signature_verdict,
            "certificates": cert_inventory,
            "pq_signature_count": len(pq_signature_certs),
            "classical_signature_count": len(classical_signature_certs),
            "unknown_signature_count": len(unknown_signature_certs),
        },
        "findings": findings,
        "limitations": [
            "A classical certificate signature is not proof that the TLS key exchange is classical; these are separate cryptographic properties.",
            "The probe checks X25519MLKEM768 only; other hybrid groups and PQ-only configurations are not assessed.",
            "A single endpoint observation does not characterize every node behind a CDN or load balancer.",
            "This is an external endpoint readiness assessment, not a complete cryptographic inventory of applications, VPNs, SSH, code signing, backups or internal PKI.",
        ],
    }
