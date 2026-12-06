"""Bounded TLS 1.2 cipher negotiation probes, constrained by local OpenSSL support."""
from __future__ import annotations
import socket, ssl
from app.scanning.scope import resolve_public_addresses

def enumerate_tls12_ciphers(host: str, port: int, timeout: float = 3.0, allow_private_addresses: bool = False, max_candidates: int = 80) -> dict:
    if not 1 <= port <= 65535: raise ValueError("Invalid port")
    if not 0.2 <= timeout <= 10: raise ValueError("Invalid timeout")
    addresses = resolve_public_addresses(host, allow_private_addresses)
    catalog = ssl.create_default_context().get_ciphers()
    names = list(dict.fromkeys(c["name"] for c in catalog if c.get("protocol") != "TLSv1.3"))[:max_candidates]
    accepted, errors = [], []
    for name in names:
        negotiated = False
        for address in addresses:
            raw = None
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2; ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                ctx.set_ciphers(name)
                raw = socket.create_connection((address, port), timeout=timeout); raw.settimeout(timeout)
                with ctx.wrap_socket(raw, server_hostname=host) as tls:
                    cipher = tls.cipher()
                    if cipher and cipher[0] == name:
                        accepted.append({"name": name, "protocol": tls.version(), "bits": cipher[2], "evidence": "successful_single_cipher_handshake"})
                    negotiated = True
                    break
            except (OSError, ssl.SSLError, ValueError):
                if raw: raw.close()
        if not negotiated: errors.append(name)
    return {"protocol": "TLSv1.2", "accepted": accepted, "tested_candidates": len(names), "local_candidate_limit": max_candidates, "rejected_or_unavailable": len(errors), "complete": len(names) == len([c for c in catalog if c.get("protocol") != "TLSv1.3"]), "limitations": ["Only cipher suites exposed by this scanner's OpenSSL build are candidates.", "TLS 1.3 cipher suite enumeration is not supported by Python ssl.set_ciphers.", "A failed handshake is not definitive proof that a cipher is disabled; server policy and middleboxes can affect results."]}
