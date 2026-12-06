"""Evidence-based TLS 1.3 post-quantum and certificate readiness probes.

The scanner offers one named group at a time. A successful TLS 1.3 handshake
therefore demonstrates that the endpoint negotiated that offered group.
Failures are never interpreted as proof that a group is disabled.
"""
from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
from typing import Any

from app.scanning.scope import resolve_public_addresses

# Hybrid groups standardized/implemented in contemporary TLS stacks. Support is
# runtime-dependent; these names are not assumed to exist in every OpenSSL build.
HYBRID_GROUPS = (
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
)
CLASSICAL_BASELINE_GROUPS = ("X25519", "secp256r1", "secp384r1")
PQ_SIGNATURE_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    **{
        f"2.16.840.1.101.3.4.3.{number}": f"SLH-DSA-{variant}"
        for number, variant in zip(
            range(20, 32),
            (
                "SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f",
                "SHA2-256s", "SHA2-256f", "SHAKE-128s", "SHAKE-128f",
                "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f",
            ),
        )
    },
}


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _connect_address(address: str, port: int) -> str:
    ip = ipaddress.ip_address(address)
    return f"[{address}]:{port}" if ip.version == 6 else f"{address}:{port}"


def _run_openssl(binary: str, args: list[str], timeout: float) -> tuple[int | None, str, str | None]:
    try:
        result = subprocess.run(
            [binary, *args],
            input=b"",
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        output = (result.stdout + b"\n" + result.stderr).decode("utf-8", errors="replace")
        return result.returncode, output, None
    except subprocess.TimeoutExpired:
        return None, "", "timeout"
    except OSError as exc:
        return None, "", type(exc).__name__


def _openssl_runtime(binary: str, timeout: float) -> dict[str, Any]:
    version_code, version_output, version_error = _run_openssl(binary, ["version"], timeout)
    groups_code, groups_output, groups_error = _run_openssl(
        binary, ["list", "-tls-groups"], timeout
    )
    local_groups = None
    if groups_code == 0:
        local_groups = {
            token.strip()
            for token in re.findall(r"[A-Za-z][A-Za-z0-9_-]+", groups_output)
        }
    return {
        "version": version_output.strip().splitlines()[0] if version_code == 0 and version_output.strip() else None,
        "version_error": version_error,
        "groups_query_supported": groups_code == 0,
        "groups_query_error": groups_error,
        "local_tls_groups": sorted(local_groups) if local_groups is not None else None,
    }


def _probe_group(
    binary: str,
    host: str,
    address: str,
    port: int,
    group: str,
    timeout: float,
) -> dict[str, Any]:
    command = [
        "s_client", "-connect", _connect_address(address, port),
        "-tls1_3", "-groups", group, "-brief",
    ]
    if not _is_ip_literal(host):
        command.extend(["-servername", host])
    code, output, error = _run_openssl(binary, command, timeout)
    if error:
        return {"group": group, "status": "inconclusive", "supported": None, "error": error}
    # OpenSSL -brief prints this exact protocol marker on a completed handshake.
    protocol_ok = re.search(r"Protocol version:\s*TLSv1\.3\b", output, re.IGNORECASE) is not None
    if code == 0 and protocol_ok:
        negotiated_group = re.search(
            r"(?:Negotiated TLS1\.3 group|Negotiated group):\s*([A-Za-z0-9_-]+)",
            output,
            re.IGNORECASE,
        )
        observed = negotiated_group.group(1) if negotiated_group else group
        return {
            "group": group,
            "status": "supported",
            "supported": True,
            "protocol": "TLSv1.3",
            "negotiated_group": observed,
            "evidence": "successful_tls13_handshake_with_single_group_offer",
        }
    lower = output.lower()
    local_unsupported_markers = (
        "unknown option",
        "groups setting not supported",
        "group has no",
        "unable to set groups",
        "no groups specified",
        "group '",
    )
    if any(marker in lower for marker in local_unsupported_markers) and (
        "group" in lower or "option" in lower
    ):
        status = "not_testable"
        reason = "local_openssl_does_not_accept_group"
    else:
        status = "inconclusive"
        reason = "handshake_not_completed"
    return {
        "group": group,
        "status": status,
        "supported": None,
        "reason": reason,
        "diagnostic": output[-1200:] if output else None,
        "returncode": code,
    }


def probe_tls13_groups(
    host: str,
    port: int,
    timeout: float = 4.0,
    allow_private_addresses: bool = False,
    openssl_binary: str | None = None,
    groups: tuple[str, ...] = HYBRID_GROUPS,
) -> dict[str, Any]:
    """Probe each TLS 1.3 group independently and report positive evidence only."""
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    if not 0.2 <= timeout <= 10:
        raise ValueError("Timeout must be between 0.2 and 10 seconds")
    if not groups or len(groups) > 16 or len(set(groups)) != len(groups):
        raise ValueError("Provide 1-16 unique TLS group names")
    if any(not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", group) for group in groups):
        raise ValueError("Invalid TLS group name")
    binary = openssl_binary or shutil.which("openssl")
    if not binary:
        return {
            "status": "not_testable",
            "reason": "openssl_cli_unavailable",
            "groups": [
                {"group": group, "status": "not_testable", "supported": None}
                for group in groups
            ],
        }

    addresses = resolve_public_addresses(host, allow_private_addresses)
    runtime = _openssl_runtime(binary, min(timeout, 2.0))
    results = []
    for group in groups:
        if runtime["local_tls_groups"] is not None and group not in runtime["local_tls_groups"]:
            results.append({
                "group": group,
                "status": "not_testable",
                "supported": None,
                "reason": "group_not_available_in_local_openssl",
            })
            continue
        group_result = None
        address_errors = []
        for address in addresses:
            candidate = _probe_group(binary, host, address, port, group, timeout)
            candidate["address"] = address
            if candidate["status"] == "supported":
                group_result = candidate
                break
            address_errors.append(candidate)
        if group_result is not None:
            results.append(group_result)
        elif address_errors and all(item["status"] == "not_testable" for item in address_errors):
            results.append({
                "group": group,
                "status": "not_testable",
                "supported": None,
                "attempts": address_errors,
            })
        else:
            results.append({
                "group": group,
                "status": "inconclusive",
                "supported": None,
                "attempts": address_errors,
            })

    supported = [item["group"] for item in results if item["status"] == "supported"]
    if supported:
        overall = "hybrid_group_supported"
    elif all(item["status"] == "not_testable" for item in results):
        overall = "not_testable"
    else:
        overall = "inconclusive"
    return {
        "status": overall,
        "supported": bool(supported) if supported else None,
        "protocol": "TLSv1.3",
        "tested_groups": results,
        "supported_groups": supported,
        "openssl": runtime,
        "resolved_addresses": addresses,
        "limitations": [
            "Each group is offered alone; successful negotiation is positive evidence for that group on the tested address.",
            "A failed handshake is inconclusive and does not prove that the server disables a group.",
            "Only the configured hybrid groups are tested; vendor-specific and future groups may be absent from this list.",
            "A load balancer may route later connections to nodes with different configurations.",
        ],
    }


def probe_pq_key_exchange(
    host: str,
    port: int,
    timeout: float = 4.0,
    allow_private_addresses: bool = False,
    openssl_binary: str | None = None,
) -> dict[str, Any]:
    """Backward-compatible alias for the multi-group TLS 1.3 PQ probe."""
    return probe_tls13_groups(
        host,
        port,
        timeout=timeout,
        allow_private_addresses=allow_private_addresses,
        openssl_binary=openssl_binary,
    )


def assess_pq_readiness(tls_result: dict, pq_probe: dict) -> dict[str, Any]:
    """Separate KEX, certificate public-key and certificate-signature posture."""
    protocols = tls_result.get("supported_protocols", [])
    certificates = tls_result.get("certificate", {}).get("certificates", [])
    key_exchange_status = pq_probe.get("status", "not_tested")

    cert_inventory = []
    classical_signature_certs = []
    pq_signature_certs = []
    unknown_signature_certs = []
    classical_public_keys = []
    pq_public_keys = []
    unknown_public_keys = []
    for cert in certificates:
        signature_oid = cert.get("signature_oid")
        public_key_oid = cert.get("public_key_oid")
        signature_name = PQ_SIGNATURE_OIDS.get(signature_oid)
        item = {
            "chain_index": cert.get("chain_index"),
            "fingerprint_sha256": cert.get("sha256_fingerprint"),
            "signature_oid": signature_oid,
            "certificate_signature_algorithm": signature_name or cert.get("signature_hash", "unknown"),
            "public_key_oid": public_key_oid,
            "public_key_algorithm": cert.get("public_key_type", "unknown"),
        }
        cert_inventory.append(item)
        signature_hash = cert.get("signature_hash", "unknown").lower()
        classical_signature_oid = (
            signature_oid.startswith("1.2.840.113549.1.1.")
            or signature_oid.startswith("1.2.840.10045.4.")
            or signature_oid in ("1.3.101.112", "1.3.101.113")
            or signature_oid in {
                "2.16.840.1.101.3.4.3.1",
                "2.16.840.1.101.3.4.3.2",
                "2.16.840.1.101.3.4.3.3",
                "2.16.840.1.101.3.4.3.4",
                "2.16.840.1.101.3.4.3.5",
                "2.16.840.1.101.3.4.3.6",
            }
        )
        if signature_name:
            pq_signature_certs.append(item)
        elif classical_signature_oid or signature_hash in {
            "md5", "sha1", "sha224", "sha256", "sha384", "sha512"
        }:
            classical_signature_certs.append(item)
        else:
            unknown_signature_certs.append(item)

        public_key_type = cert.get("public_key_type", "unknown")
        if public_key_type in ("RSA", "EC", "DSA", "Ed25519", "Ed448"):
            classical_public_keys.append(item)
        elif public_key_type.lower().startswith(("ml-dsa", "slh-dsa")):
            pq_public_keys.append(item)
        else:
            unknown_public_keys.append(item)

    if key_exchange_status == "hybrid_group_supported":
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
    if key_exchange_status == "hybrid_group_supported":
        findings.append({
            "id": "pqc-hybrid-key-exchange-supported",
            "title": "Hybrid post-quantum TLS key exchange supported",
            "severity": "info",
            "confidence": "confirmed",
            "evidence": {
                "groups": pq_probe.get("supported_groups", []),
                "protocol": "TLSv1.3",
            },
            "description": "The endpoint completed a TLS 1.3 handshake when a supported hybrid post-quantum group was the only group offered.",
        })
    if classical_signature_certs:
        findings.append({
            "id": "pqc-classical-certificate-signature",
            "title": "Classical certificate signature observed",
            "severity": "info",
            "confidence": "confirmed",
            "evidence": {"certificates": classical_signature_certs},
            "description": "The presented certificate chain contains a classical certificate signature algorithm. This is a long-term quantum migration concern, not evidence of a present-day cryptographic break.",
        })
    if classical_public_keys:
        findings.append({
            "id": "pqc-classical-certificate-public-key",
            "title": "Classical certificate public key observed",
            "severity": "info",
            "confidence": "confirmed",
            "evidence": {"certificates": classical_public_keys},
            "description": "The presented certificate chain contains classical public keys. Inventory them for quantum-resistant PKI migration; this is not a present-day cryptographic break.",
        })

    return {
        "standards": {
            "key_encapsulation": "NIST FIPS 203 (ML-KEM)",
            "digital_signatures": [
                "NIST FIPS 204 (ML-DSA)",
                "NIST FIPS 205 (SLH-DSA)",
            ],
        },
        "tls13_observed": "TLSv1.3" in protocols,
        "key_exchange": {
            "verdict": key_exchange_verdict,
            "probe_status": key_exchange_status,
            "tested_groups": pq_probe.get("tested_groups", []),
            "supported_groups": pq_probe.get("supported_groups", []),
        },
        "certificate_signatures": {
            "verdict": signature_verdict,
            "certificates": cert_inventory,
            "pq_signature_count": len(pq_signature_certs),
            "classical_signature_count": len(classical_signature_certs),
            "unknown_signature_count": len(unknown_signature_certs),
        },
        "certificate_public_keys": {
            "verdict": (
                "pq_public_key_observed"
                if pq_public_keys and not classical_public_keys and not unknown_public_keys
                else "classical_public_key_observed"
                if classical_public_keys
                else "unknown"
                if unknown_public_keys
                else "not_observed"
            ),
            "pq_key_count": len(pq_public_keys),
            "classical_key_count": len(classical_public_keys),
            "unknown_key_count": len(unknown_public_keys),
        },
        "findings": findings,
        "limitations": [
            "TLS key exchange, certificate public keys and certificate issuer signatures are separate properties and are reported separately.",
            "A hybrid key exchange does not make a classical certificate signature quantum-resistant.",
            "Certificate inventory covers only the chain exposed by the TLS peer and parser; it is not an inventory of every PKI certificate.",
            "A single endpoint observation does not characterize all nodes behind a CDN or load balancer.",
        ],
    }
