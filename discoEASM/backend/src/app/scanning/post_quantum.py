"""TLS 1.3 negotiation inventory and evidence-based post-quantum readiness.

Each candidate is offered alone. A completed handshake is positive evidence
that the peer negotiated that candidate for that connection. A failed
handshake is inconclusive, never proof that the peer does not support it.
"""
from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from app.scanning.scope import resolve_public_addresses

# IANA TLS Supported Groups: RFC 10024 final PQ/T groups plus classical baselines.
TLS13_GROUPS = (
    # Final PQ/T hybrid groups (RFC 10024) and standalone ML-KEM registry entries.
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM512",
    "MLKEM768",
    "MLKEM1024",
    # Draft/experimental hybrid groups are inventoried separately by name.
    "SecP256r1MLKEM512",
    "MLKEM512X25519",
    "MLKEM1024X448",
    "curveSM2MLKEM768",
    # Classical TLS 1.3 groups.
    "X25519",
    "X448",
    "secp256r1",
    "secp384r1",
    "secp521r1",
    "brainpoolP256r1tls13",
    "brainpoolP384r1tls13",
    "brainpoolP512r1tls13",
    "GC256A",
    "GC256B",
    "GC256C",
    "GC256D",
    "GC512A",
    "GC512B",
    "GC512C",
    "GC512D",
    "curveSM2",
    "ffdhe2048",
    "ffdhe3072",
    "ffdhe4096",
    "ffdhe6144",
    "ffdhe8192",
)

# TLS 1.3 cipher suites (IANA registry). These define AEAD + transcript hash,
# not the key exchange or signature algorithm.
TLS13_CIPHER_SUITES = (
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_CCM_SHA256",
    "TLS_AES_128_CCM_8_SHA256",
    "TLS_ASCONAEAD128_ASCONHASH256",
    "TLS_ASCONAEAD128_SHA256",
    "TLS_AES_128_GCM_ASCONHASH256",
    "TLS_AES_128_CCM_ASCONHASH256",
)

# OpenSSL sigalg names. ML-DSA/SLH-DSA identifiers are present in the IANA
# registry as draft-referenced assignments at the registry snapshot used here;
# they are reported separately from the established classical schemes.
TLS13_SIGNATURE_SCHEMES = (
    "ecdsa_secp256r1_sha256",
    "ecdsa_secp384r1_sha384",
    "ecdsa_secp521r1_sha512",
    "rsa_pss_rsae_sha256",
    "rsa_pss_rsae_sha384",
    "rsa_pss_rsae_sha512",
    "rsa_pss_pss_sha256",
    "rsa_pss_pss_sha384",
    "rsa_pss_pss_sha512",
    "ed25519",
    "ed448",
    "mldsa44",
    "mldsa65",
    "mldsa87",
    "slhdsa_sha2_128s",
    "slhdsa_sha2_128f",
    "slhdsa_sha2_192s",
    "slhdsa_sha2_192f",
    "slhdsa_sha2_256s",
    "slhdsa_sha2_256f",
    "slhdsa_shake_128s",
    "slhdsa_shake_128f",
    "slhdsa_shake_192s",
    "slhdsa_shake_192f",
    "slhdsa_shake_256s",
    "slhdsa_shake_256f",
)

PQ_SIGNATURE_NAMES = {
    "mldsa44": "ML-DSA-44",
    "mldsa65": "ML-DSA-65",
    "mldsa87": "ML-DSA-87",
    "slhdsa_sha2_128s": "SLH-DSA-SHA2-128s",
    "slhdsa_sha2_128f": "SLH-DSA-SHA2-128f",
    "slhdsa_sha2_192s": "SLH-DSA-SHA2-192s",
    "slhdsa_sha2_192f": "SLH-DSA-SHA2-192f",
    "slhdsa_sha2_256s": "SLH-DSA-SHA2-256s",
    "slhdsa_sha2_256f": "SLH-DSA-SHA2-256f",
    "slhdsa_shake_128s": "SLH-DSA-SHAKE-128s",
    "slhdsa_shake_128f": "SLH-DSA-SHAKE-128f",
    "slhdsa_shake_192s": "SLH-DSA-SHAKE-192s",
    "slhdsa_shake_192f": "SLH-DSA-SHAKE-192f",
    "slhdsa_shake_256s": "SLH-DSA-SHAKE-256s",
    "slhdsa_shake_256f": "SLH-DSA-SHAKE-256f",
}

# RFC 9881 reuses id-ml-dsa-* for both SPKI public keys and signatures.
PQ_PUBLIC_KEY_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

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


def _run(binary: str, args: list[str], timeout: float) -> tuple[int | None, str, str | None]:
    try:
        result = subprocess.run(
            [binary, *args], input=b"", capture_output=True,
            timeout=timeout, check=False,
        )
        output = (result.stdout + b"\n" + result.stderr).decode("utf-8", errors="replace")
        return result.returncode, output, None
    except subprocess.TimeoutExpired:
        return None, "", "timeout"
    except OSError as exc:
        return None, "", type(exc).__name__


def _runtime(binary: str, timeout: float) -> dict[str, Any]:
    code, version, error = _run(binary, ["version"], timeout)
    groups_code, groups_text, groups_error = _run(binary, ["list", "-tls-groups"], timeout)
    sig_code, sig_text, sig_error = _run(binary, ["list", "-signature-algorithms"], timeout)
    local_groups = None
    if groups_code == 0:
        local_groups = set(re.findall(r"[A-Za-z][A-Za-z0-9_-]+", groups_text))
    local_sigalgs = None
    if sig_code == 0:
        local_sigalgs = set(re.findall(r"[A-Za-z][A-Za-z0-9_-]+", sig_text))
    return {
        "version": version.strip().splitlines()[0] if code == 0 and version.strip() else None,
        "version_error": error,
        "groups_query_supported": groups_code == 0,
        "groups_query_error": groups_error,
        "local_groups": sorted(local_groups) if local_groups is not None else None,
        "provider_algorithms_query_supported": sig_code == 0,
        "provider_algorithms_query_error": sig_error,
        "local_provider_signature_primitives": sorted(local_sigalgs) if local_sigalgs is not None else None,
    }


def _handshake(
    binary: str, host: str, address: str, port: int, timeout: float,
    option: str, candidate: str, trace: bool = False,
) -> dict[str, Any]:
    command = [
        "s_client", "-connect", _connect_address(address, port),
        "-tls1_3", option, candidate, "-brief",
    ]
    if trace:
        command.append("-trace")
    if not _is_ip_literal(host):
        command.extend(["-servername", host])
    code, output, error = _run(binary, command, timeout)
    if error:
        return {"candidate": candidate, "status": "inconclusive", "supported": None, "error": error}
    protocol_ok = re.search(r"Protocol version:\s*TLSv1\.3\b", output, re.I) is not None
    if code == 0 and protocol_ok:
        return {
            "candidate": candidate,
            "status": "negotiated",
            "supported": True,
            "protocol": "TLSv1.3",
            "evidence": "successful_tls13_single_candidate_handshake",
            "diagnostic": output[-3000:] if trace else None,
        }
    local_error = any(marker in output.lower() for marker in (
        "unknown option", "no cipher match", "no ciphers available",
        "no groups specified", "unable to set groups", "no signature algorithms",
        "unknown signature algorithm", "invalid command",
    ))
    return {
        "candidate": candidate,
        "status": "not_testable" if local_error else "inconclusive",
        "supported": None,
        "reason": "scanner_runtime_does_not_support_candidate" if local_error else "handshake_not_completed",
        "diagnostic": output[-1200:] if output else None,
        "returncode": code,
    }


def _probe_dimension(
    binary: str, host: str, addresses: list[str], port: int,
    candidates: tuple[str, ...], option: str, timeout: float,
    local_names: set[str] | None = None, trace: bool = False,
    address_limit: int = 4,
) -> dict[str, Any]:
    # Bound scan cost for hosts with large DNS pools; probe candidates concurrently.
    bounded_addresses = addresses[:address_limit]
    def probe_candidate(candidate: str) -> dict[str, Any]:
        if local_names is not None and candidate not in local_names:
            return {"candidate": candidate, "status": "not_testable", "supported": None,
                    "reason": "candidate_not_available_in_scanner_openssl"}
        attempts = []
        for address in bounded_addresses:
            result = _handshake(binary, host, address, port, timeout, option, candidate, trace=trace)
            result["address"] = address
            attempts.append(result)
            if result["status"] == "negotiated":
                return {**result, "candidate": candidate}
        if attempts and all(item["status"] == "not_testable" for item in attempts):
            return {"candidate": candidate, "status": "not_testable", "supported": None, "attempts": attempts}
        return {"candidate": candidate, "status": "inconclusive", "supported": None, "attempts": attempts}
    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(probe_candidate, candidates))
    negotiated = [item["candidate"] for item in results if item["status"] == "negotiated"]
    return {
        "results": results,
        "negotiated_candidates": negotiated,
        "confirmed_count": len(negotiated),
        "not_testable_count": sum(item["status"] == "not_testable" for item in results),
        "inconclusive_count": sum(item["status"] == "inconclusive" for item in results),
        "catalog_count": len(candidates),
        "catalog_complete": all(item["status"] != "not_testable" for item in results),
        "addresses_tested": bounded_addresses,
        "address_limit": address_limit,
        "parallel_workers": 8,
    }

def probe_tls13_negotiation(
    host: str,
    port: int,
    timeout: float = 4.0,
    allow_private_addresses: bool = False,
    openssl_binary: str | None = None,
    max_addresses: int | None = None,
) -> dict[str, Any]:
    """Individually probe TLS 1.3 groups, cipher suites and signature schemes."""
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    if not 0.2 <= timeout <= 10:
        raise ValueError("Timeout must be between 0.2 and 10 seconds")
    binary = openssl_binary or shutil.which("openssl")
    if not binary:
        return {
            "status": "not_testable",
            "reason": "openssl_cli_unavailable",
            "key_exchange": {"results": []},
            "cipher_suites": {"results": []},
            "signature_schemes": {"results": []},
        }
    addresses = (
        resolve_public_addresses(host, allow_private_addresses)
        if max_addresses is None
        else resolve_public_addresses(host, allow_private_addresses, max_addresses=max_addresses)
    )
    runtime = _runtime(binary, min(timeout, 2.0))
    groups = _probe_dimension(
        binary, host, addresses, port, TLS13_GROUPS, "-groups", timeout,
        set(runtime["local_groups"]) if runtime["local_groups"] is not None else None,
        address_limit=2 if max_addresses is not None else 4,
    )
    ciphers = _probe_dimension(
        binary, host, addresses, port, TLS13_CIPHER_SUITES, "-ciphersuites", timeout,
        address_limit=2 if max_addresses is not None else 4,
    )
    # "openssl list -signature-algorithms" lists provider primitives, not
    # TLS SignatureScheme names. Do not use it to pre-filter TLS sigalgs.
    sigalgs = _probe_dimension(
        binary, host, addresses, port, TLS13_SIGNATURE_SCHEMES, "-sigalgs", timeout,
        local_names=None, trace=True,
        address_limit=2 if max_addresses is not None else 4,
    )
    observed_sigalgs = []
    for item in sigalgs["results"]:
        if item["status"] == "negotiated":
            trace_text = item.get("diagnostic") or ""
            match = re.search(
                r"(?:Peer signature type|Signature Algorithm|signature algorithm)\s*[:=]\s*([A-Za-z0-9_./-]+)",
                trace_text, re.I,
            )
            item["server_certificate_verify_signature"] = match.group(1) if match else None
            if match:
                observed_sigalgs.append(match.group(1))
    pq_groups = [name for name in groups["negotiated_candidates"] if "MLKEM" in name.upper()]
    pq_sigs = [
        name for name in sigalgs["negotiated_candidates"]
        if name.lower() in PQ_SIGNATURE_NAMES
    ]
    return {
        "status": "completed_with_evidence",
        "protocol": "TLSv1.3",
        "target": {"host": host, "port": port, "addresses": addresses},
        "scanner_runtime": runtime,
        "key_exchange": {
            **groups,
            "pq_hybrid_groups": pq_groups,
            "classical_groups": [
                name for name in groups["negotiated_candidates"]
                if name not in pq_groups
            ],
            "interpretation": "A successful isolated group offer confirms a negotiated key-share group for that connection. Failures are inconclusive.",
        },
        "cipher_suites": {
            **ciphers,
            "interpretation": "A successful isolated cipher-suite offer confirms the TLS 1.3 AEAD/hash suite selected for that connection. It says nothing about the KEX group or signature scheme.",
        },
        "signature_schemes": {
            **sigalgs,
            "pq_signature_schemes": pq_sigs,
            "classical_signature_schemes": [
                name for name in sigalgs["negotiated_candidates"]
                if name.lower() not in PQ_SIGNATURE_NAMES
            ],
            "observed_server_certificate_verify_signatures": observed_sigalgs,
            "interpretation": "Successful isolated offers show that the server can complete a handshake with a compatible signature scheme. The CertificateVerify algorithm is included only when parsed from OpenSSL trace output.",
        },
        "post_quantum_summary": {
            "hybrid_or_pq_key_exchange_observed": bool(pq_groups),
            "pq_signature_scheme_accepted": bool(pq_sigs),
            "pq_signature_scheme_names": pq_sigs,
            "pq_key_exchange_groups": pq_groups,
            "overall": (
                "pqc_key_exchange_and_signature_capability_observed"
                if pq_groups and pq_sigs
                else "pqc_key_exchange_only_observed"
                if pq_groups
                else "pqc_signature_capability_only_observed"
                if pq_sigs
                else "no_positive_pqc_negotiation_evidence"
            ),
        },
        "limitations": [
            "This is an active client-offer matrix, not passive capture of every ClientHello a production client might send.",
            "A successful probe confirms support only for the tested address and connection; load balancers may route to different backends.",
            "A failed probe cannot distinguish server rejection from scanner OpenSSL/provider limitations, middleboxes, rate limits or transient network failures.",
            "TLS 1.3 cipher suites specify AEAD and transcript hash; they do not encode key exchange or certificate signatures.",
            "The signature scheme selected for CertificateVerify is reported only when the OpenSSL trace exposes a parseable value.",
            "ML-DSA and SLH-DSA TLS signature scheme identifiers are draft-referenced in the IANA registry snapshot; successful negotiation should be labelled experimental/interoperability evidence, not assumed universal deployment.",
        ],
    }


def probe_tls13_groups(
    host: str,
    port: int,
    timeout: float = 4.0,
    allow_private_addresses: bool = False,
    openssl_binary: str | None = None,
    groups: tuple[str, ...] = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"),
) -> dict[str, Any]:
    """Backward-compatible isolated hybrid group probe."""
    if not groups or len(groups) > 16 or len(set(groups)) != len(groups):
        raise ValueError("Provide 1-16 unique TLS group names")
    if any(not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", group) for group in groups):
        raise ValueError("Invalid TLS group name")
    binary = openssl_binary or shutil.which("openssl")
    if not binary:
        return {"status": "not_testable", "reason": "openssl_cli_unavailable", "tested_groups": []}
    addresses = resolve_public_addresses(host, allow_private_addresses)
    runtime = _runtime(binary, min(timeout, 2.0))
    local = set(runtime["local_groups"]) if runtime["local_groups"] is not None else None
    dimension = _probe_dimension(binary, host, addresses, port, groups, "-groups", timeout, local)
    supported = dimension["negotiated_candidates"]
    return {
        "status": "hybrid_group_supported" if supported else (
            "not_testable" if dimension["not_testable_count"] == len(groups) else "inconclusive"
        ),
        "supported": bool(supported) if supported else None,
        "protocol": "TLSv1.3",
        "tested_groups": [
            {**item, "group": item["candidate"], "reason": "group_not_available_in_local_openssl" if item.get("reason") == "candidate_not_available_in_scanner_openssl" else item.get("reason")}
            for item in dimension["results"]
        ],
        "supported_groups": supported,
        "openssl": runtime,
        "resolved_addresses": addresses,
        "limitations": ["Each group is offered alone; successful negotiation is positive evidence.", "Failed handshakes are inconclusive."],
    }


def probe_pq_key_exchange(
    host: str, port: int, timeout: float = 4.0,
    allow_private_addresses: bool = False, openssl_binary: str | None = None,
) -> dict[str, Any]:
    """Backward-compatible alias for the hybrid key exchange probe."""
    return probe_tls13_groups(
        host, port, timeout=timeout,
        allow_private_addresses=allow_private_addresses,
        openssl_binary=openssl_binary,
    )


def assess_pq_readiness(tls_result: dict, pq_probe: dict) -> dict[str, Any]:
    """Separate KEX, certificate public key and issuer signature posture."""
    protocols = tls_result.get("supported_protocols", [])
    certificates = tls_result.get("certificate", {}).get("certificates", [])
    cert_inventory = []
    classical_signature_certs, pq_signature_certs, unknown_signature_certs = [], [], []
    classical_public_keys, pq_public_keys, unknown_public_keys = [], [], []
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
        classical_oid = bool(signature_oid) and (
            signature_oid.startswith("1.2.840.113549.1.1.")
            or signature_oid.startswith("1.2.840.10045.4.")
            or signature_oid in ("1.3.101.112", "1.3.101.113")
            or signature_oid in {f"2.16.840.1.101.3.4.3.{i}" for i in range(1, 7)}
        )
        if signature_name:
            pq_signature_certs.append(item)
        elif classical_oid or signature_hash in {"md5", "sha1", "sha224", "sha256", "sha384", "sha512"}:
            classical_signature_certs.append(item)
        else:
            unknown_signature_certs.append(item)
        key_type = cert.get("public_key_type", "unknown")
        normalized_key_type = key_type.lower().replace("_", "").replace("-", "")
        public_key_name = PQ_PUBLIC_KEY_OIDS.get(public_key_oid)
        if public_key_name:
            item["public_key_algorithm"] = public_key_name
            pq_public_keys.append(item)
        elif normalized_key_type.startswith(("mldsa", "slhdsa")):
            pq_public_keys.append(item)
        elif key_type in ("RSA", "EC", "DSA", "Ed25519", "Ed448"):
            classical_public_keys.append(item)
        else:
            unknown_public_keys.append(item)

    pq_status = pq_probe.get("status", "not_tested")
    key_verdict = (
        "hybrid_pq_supported" if pq_status == "hybrid_group_supported"
        else "unknown" if pq_status == "inconclusive"
        else "not_tested"
    )
    signature_verdict = (
        "pq_signature_observed" if pq_signature_certs and not classical_signature_certs and not unknown_signature_certs
        else "classical_signature_observed" if classical_signature_certs
        else "unknown" if unknown_signature_certs
        else "not_observed"
    )
    findings = []
    if key_verdict == "hybrid_pq_supported":
        findings.append({
            "id": "pqc-hybrid-key-exchange-supported",
            "title": "Hybrid post-quantum TLS key exchange supported",
            "severity": "info", "confidence": "confirmed",
            "evidence": {"groups": pq_probe.get("supported_groups", []), "protocol": "TLSv1.3"},
            "description": "A TLS 1.3 handshake completed with a hybrid ML-KEM group as the only offered group.",
        })
    if classical_signature_certs:
        findings.append({
            "id": "pqc-classical-certificate-signature",
            "title": "Classical certificate signature observed",
            "severity": "info", "confidence": "confirmed",
            "evidence": {"certificates": classical_signature_certs},
            "description": "The presented certificate chain contains classical signatures; this is a long-term quantum migration concern, not a present-day cryptographic break.",
        })
    if classical_public_keys:
        findings.append({
            "id": "pqc-classical-certificate-public-key",
            "title": "Classical certificate public key observed",
            "severity": "info", "confidence": "confirmed",
            "evidence": {"certificates": classical_public_keys},
            "description": "The presented chain contains classical public keys; inventory them for quantum-resistant PKI migration.",
        })
    return {
        "standards": {
            "key_encapsulation": "NIST FIPS 203 (ML-KEM)",
            "digital_signatures": ["NIST FIPS 204 (ML-DSA)", "NIST FIPS 205 (SLH-DSA)"],
        },
        "tls13_observed": "TLSv1.3" in protocols,
        "key_exchange": {
            "verdict": key_verdict,
            "probe_status": pq_status,
            "tested_groups": pq_probe.get("tested_groups", []),
            "supported_groups": pq_probe.get("supported_groups", []),
        },
        "certificate_signatures": {
            "verdict": (
                "mixed_pq_and_classical_observed"
                if pq_signature_certs and classical_signature_certs
                else signature_verdict
            ),
            "certificates": cert_inventory,
            "pq_signature_count": len(pq_signature_certs),
            "classical_signature_count": len(classical_signature_certs),
            "unknown_signature_count": len(unknown_signature_certs),
        },
        "certificate_public_keys": {
            "verdict": (
                "mixed_pq_and_classical_observed"
                if pq_public_keys and classical_public_keys
                else "pq_public_key_observed" if pq_public_keys and not unknown_public_keys
                else "classical_public_key_observed" if classical_public_keys
                else "unknown" if unknown_public_keys else "not_observed"
            ),
            "pq_key_count": len(pq_public_keys),
            "classical_key_count": len(classical_public_keys),
            "unknown_key_count": len(unknown_public_keys),
        },
        "findings": findings,
        "limitations": [
            "TLS key exchange, certificate public keys and issuer signatures are separate properties.",
            "A hybrid key exchange does not make a classical certificate signature quantum-resistant.",
            "Only the chain exposed by the peer is inventoried.",
        ],
    }
