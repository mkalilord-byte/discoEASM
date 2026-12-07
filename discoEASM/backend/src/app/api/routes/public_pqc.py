"""Unauthenticated, read-only public PQC readiness assessment endpoint."""
from __future__ import annotations

import asyncio
import ipaddress
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from app.scanning.scope import ScopeError, normalize_host, resolve_public_addresses
from app.scanning.tls import scan_tls_posture
from app.scanning.ciphers import enumerate_tls12_ciphers
from app.scanning.http import scan_https_headers
from app.scanning.post_quantum import probe_tls13_negotiation, assess_pq_readiness

router = APIRouter(tags=["public-pqc"])
_SCAN_LIMIT = asyncio.Semaphore(2)
_REQUESTS: dict[str, deque[float]] = defaultdict(deque)


class PublicReadinessRequest(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    port: int | None = Field(default=None, ge=1, le=65535)


def _parse_target(value: str, explicit_port: int | None) -> tuple[str, int]:
    raw = value.strip()
    if not raw:
        raise ValueError("Inserisci un hostname o URL HTTPS.")
    candidate = raw if "://" in raw else "https://" + raw
    parsed = urlsplit(candidate)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("Sono accettati solo hostname o URL HTTPS.")
    if parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Inserisci solo hostname e porta, senza credenziali, path o query.")
    host = normalize_host(parsed.hostname)
    port = explicit_port or parsed.port or 443
    if not 1 <= port <= 65535:
        raise ValueError("Porta non valida.")
    return host, port


def _rate_limit(client: str) -> None:
    now = time.monotonic()
    bucket = _REQUESTS[client]
    while bucket and now - bucket[0] > 60:
        bucket.popleft()
    if len(bucket) >= 5:
        raise HTTPException(status_code=429, detail="Limite raggiunto: massimo 5 scansioni al minuto.")
    bucket.append(now)


def _scan(host: str, port: int) -> dict:
    # Each scanner resolves and rejects non-global addresses before opening sockets.
    tls = scan_tls_posture(host, port, timeout=3.0, allow_private_addresses=False)
    ciphers = enumerate_tls12_ciphers(host, port, timeout=0.7, allow_private_addresses=False, max_candidates=30)
    http = scan_https_headers(host, port, timeout=3.0, allow_private_addresses=False)
    matrix = probe_tls13_negotiation(host, port, timeout=2.5, allow_private_addresses=False)
    pq_groups = matrix.get("key_exchange", {}).get("pq_hybrid_groups", [])
    group_results = matrix.get("key_exchange", {}).get("results", [])
    pq_probe = {
        "status": "hybrid_group_supported" if pq_groups else (
            "not_testable" if group_results and all(x.get("status") == "not_testable" for x in group_results)
            else "inconclusive"
        ),
        "supported_groups": pq_groups,
        "tested_groups": group_results,
    }
    pq = assess_pq_readiness(tls, pq_probe)
    pq["tls13_negotiation"] = matrix
    pq["negotiated_pqc_summary"] = matrix.get("post_quantum_summary", {})
    trust = tls.get("certificate_trust", {}).get("status")
    tls13 = "TLSv1.3" in tls.get("supported_protocols", [])
    pq_certificate = (
        pq.get("certificate_signatures", {}).get("verdict") == "pq_signature_observed"
        and pq.get("certificate_public_keys", {}).get("verdict") == "pq_public_key_observed"
    )
    pq_kex = bool(pq_groups)
    # "Ready" is deliberately strict; remote TLS probing cannot certify enterprise PKI governance.
    if tls13 and trust == "valid" and pq_kex and pq_certificate:
        verdict = "ready"
    elif tls13 and trust == "valid" and (pq_kex or matrix.get("post_quantum_summary", {}).get("pq_signature_scheme_accepted")):
        verdict = "near"
    else:
        verdict = "far"
    findings = tls.get("findings", []) + http.get("findings", []) + pq.get("findings", [])
    return {
        "target": {"host": host, "port": port, "scheme": "https"},
        "verdict": verdict,
        "summary": {
            "tls13": tls13,
            "certificate_trust": trust,
            "pqc_hybrid_key_exchange": pq_kex,
            "pqc_signature_scheme_accepted": matrix.get("post_quantum_summary", {}).get("pq_signature_scheme_accepted", False),
            "pqc_certificate_signature": pq.get("certificate_signatures", {}).get("verdict"),
            "pqc_certificate_public_key": pq.get("certificate_public_keys", {}).get("verdict"),
            "pki_public_indicators": "certificate chain, hostname and trust-store validation only",
        },
        "tls": tls,
        "cipher_enumeration": ciphers,
        "http": http,
        "post_quantum": pq,
        "tls13_negotiation": matrix,
        "findings": findings,
        "limitations": [
            "This is an external endpoint assessment, not an audit of internal CA, HSM, issuance, revocation or certificate lifecycle processes.",
            "A classical certificate chain is not made post-quantum by negotiating a hybrid TLS key exchange.",
            "A failed candidate handshake is inconclusive; scanner OpenSSL support, middleboxes and server routing can affect results.",
            "Results describe the tested endpoint and time; load balancers may route subsequent connections to different backends.",
            "Only publicly routable destinations are permitted. Deploy with network-level egress restrictions and a shared rate limiter before exposing it to the Internet.",
        ],
        "scanned_at": tls.get("scanned_at"),
    }


@router.post("/api/public/pqc-readiness")
async def public_pqc_readiness(payload: PublicReadinessRequest, request: Request):
    client = request.client.host if request.client else "unknown"
    _rate_limit(client)
    try:
        host, port = _parse_target(payload.target, payload.port)
        # Reject private, loopback, link-local, multicast, reserved and mixed DNS answers.
        resolve_public_addresses(host, allow_private_addresses=False)
    except (ValueError, ScopeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if _SCAN_LIMIT.locked():
        raise HTTPException(status_code=429, detail="Scanner occupato. Riprova tra poco.")
    async with _SCAN_LIMIT:
        try:
            return await run_in_threadpool(_scan, host, port)
        except (ScopeError, OSError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=f"Scansione non completata: {exc}") from exc
