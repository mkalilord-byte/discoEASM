"""Public, read-only PQC readiness assessment API.

Internet exposure controls (shared rate limiting and egress filtering) are
provided by the dedicated Kubernetes deployment, not process-local counters.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from app.scanning.scope import ScopeError, normalize_host, resolve_public_addresses
from app.scanning.tls import scan_tls_posture
from app.scanning.ciphers import enumerate_tls12_ciphers
from app.scanning.http import scan_https_headers
from app.scanning.post_quantum import probe_tls13_negotiation, assess_pq_readiness
from app.scanning.pqc_assessment import build_readiness_profiles
from app.scanning.public_statistics import public_statistics, record_scan

logger = logging.getLogger("pqc.portal")
router = APIRouter(tags=["public-pqc"])

MAX_CONCURRENT_SCANS = 5
MAX_QUEUED_SCANS = 20
SCAN_QUEUE_TIMEOUT_SECONDS = 30
_SCAN_LIMIT = asyncio.Semaphore(MAX_CONCURRENT_SCANS)
_QUEUE_LOCK = asyncio.Lock()
_QUEUED_SCANS = 0
MAX_DNS_ADDRESSES = 4
SCAN_RATE_LIMIT_PER_MINUTE = 3
SCAN_RATE_LIMIT_PER_HOUR = 20
_RATE_LOCK = asyncio.Lock()
_SCAN_REQUESTS_BY_IP: dict[str, list[float]] = {}

async def enforce_scan_rate_limit(client_ip: str) -> None:
    try:
        if ipaddress.ip_address(client_ip).is_loopback:
            return
    except ValueError:
        pass
    now = time.monotonic()
    async with _RATE_LOCK:
        for ip in list(_SCAN_REQUESTS_BY_IP):
            kept = [stamp for stamp in _SCAN_REQUESTS_BY_IP[ip] if now - stamp < 3600]
            if kept:
                _SCAN_REQUESTS_BY_IP[ip] = kept
            else:
                del _SCAN_REQUESTS_BY_IP[ip]
        if client_ip not in _SCAN_REQUESTS_BY_IP and len(_SCAN_REQUESTS_BY_IP) >= 10000:
            raise HTTPException(503, detail='Rate limiter temporaneamente saturo; riprova più tardi.', headers={'Retry-After': '60'})
        timestamps = _SCAN_REQUESTS_BY_IP.setdefault(client_ip, [])
        minute = [stamp for stamp in timestamps if now - stamp < 60]
        if len(minute) >= SCAN_RATE_LIMIT_PER_MINUTE:
            retry = max(1, int(60 - (now - minute[0])))
            raise HTTPException(429, detail='Limite raggiunto: massimo 3 scansioni al minuto per IP.', headers={'Retry-After': str(retry)})
        if len(timestamps) >= SCAN_RATE_LIMIT_PER_HOUR:
            retry = max(1, int(3600 - (now - timestamps[0])))
            raise HTTPException(429, detail='Limite raggiunto: massimo 20 scansioni all’ora per IP.', headers={'Retry-After': str(retry)})
        timestamps.append(now)

async def enforce_report_rate_limit(client_ip: str) -> None:
    now = time.monotonic()
    key = 'report:' + client_ip
    async with _RATE_LOCK:
        if key not in _SCAN_REQUESTS_BY_IP and len(_SCAN_REQUESTS_BY_IP) >= 10000:
            raise HTTPException(503, detail='Rate limiter temporaneamente saturo; riprova più tardi.', headers={'Retry-After': '60'})
        timestamps = _SCAN_REQUESTS_BY_IP.setdefault(key, [])
        timestamps[:] = [stamp for stamp in timestamps if now - stamp < 60]
        if len(timestamps) >= 10:
            retry = max(1, int(60 - (now - timestamps[0])))
            raise HTTPException(429, detail='Limite raggiunto: massimo 10 esportazioni al minuto per IP.', headers={'Retry-After': str(retry)})
        timestamps.append(now)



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
    try:
        url_port = parsed.port
    except ValueError as exc:
        raise ValueError("Porta non valida nell'URL.") from exc
    if explicit_port is not None and url_port is not None and explicit_port != url_port:
        raise ValueError("La porta indicata nel campo deve coincidere con quella presente nell'URL.")
    host = normalize_host(parsed.hostname)
    port = explicit_port if explicit_port is not None else (url_port or 443)
    if not 1 <= port <= 65535:
        raise ValueError("Porta non valida.")
    return host, port


def classify_readiness(
    *,
    tls13: bool,
    certificate_trust: str | None,
    pqc_key_exchange: bool,
    pqc_signature_scheme: bool,
    pqc_certificate_signature: str | None,
    pqc_certificate_public_key: str | None,
) -> tuple[str, list[str]]:
    """Conservative, deterministic verdict based only on observed evidence."""
    reasons: list[str] = []
    trusted = certificate_trust == "valid"
    pq_signature = pqc_certificate_signature in (
        "pq_signature_observed", "mixed_pq_and_classical_observed"
    )
    pq_public_key = pqc_certificate_public_key in (
        "pq_public_key_observed", "mixed_pq_and_classical_observed"
    )

    if not tls13:
        reasons.append("TLS 1.3 non è stato osservato.")
    if not trusted:
        reasons.append("La catena TLS non è stata validata come trusted.")
    if not pqc_key_exchange:
        reasons.append("Nessun key exchange ibrido/PQC è stato negoziato con successo.")
    if not pqc_signature_scheme:
        reasons.append("Nessuno schema di firma PQC è stato negoziato con successo.")
    if not pq_signature:
        reasons.append("La catena presentata non dimostra una firma del certificato PQC.")
    if not pq_public_key:
        reasons.append("La catena presentata non dimostra una chiave pubblica PQC.")

    if tls13 and trusted and pqc_key_exchange and pqc_signature_scheme and pq_signature and pq_public_key:
        return "ready", ["TLS 1.3, trust e key exchange ibrido/PQC sono confermati; la catena presentata mostra firme e chiavi PQC."]
    if tls13 and trusted and (pqc_key_exchange or pqc_signature_scheme or pq_signature or pq_public_key):
        return "near", reasons
    return "far", reasons


def _scan(host: str, port: int) -> dict:
    # Resolve before any probe and reject mixed/private/special-use DNS answers.
    addresses = resolve_public_addresses(host, allow_private_addresses=False, max_addresses=4)
    if len(addresses) > MAX_DNS_ADDRESSES:
        raise ScopeError("Il target risolve a troppi indirizzi; scansione rifiutata.")

    tls = scan_tls_posture(host, port, timeout=2.5, allow_private_addresses=False, max_addresses=4)
    ciphers = enumerate_tls12_ciphers(
        host, port, timeout=0.5, allow_private_addresses=False, max_candidates=16, max_addresses=4
    )
    http = scan_https_headers(host, port, timeout=2.5, allow_private_addresses=False, max_addresses=4)
    matrix = probe_tls13_negotiation(
        host, port, timeout=0.8, allow_private_addresses=False, max_addresses=4
    )

    pq_groups = matrix.get("key_exchange", {}).get("pq_hybrid_groups", [])
    pq_summary = matrix.get("post_quantum_summary", {})
    pq_probe = {
        "status": "hybrid_group_supported" if pq_groups else (
            "not_testable" if matrix.get("status") == "not_testable" else "inconclusive"
        ),
        "supported_groups": pq_groups,
        "tested_groups": matrix.get("key_exchange", {}).get("results", []),
    }
    pq = assess_pq_readiness(tls, pq_probe)
    pq["tls13_negotiation"] = matrix
    pq["negotiated_pqc_summary"] = pq_summary

    trust = tls.get("certificate_trust", {}).get("status")
    tls13 = "TLSv1.3" in tls.get("supported_protocols", [])
    cert_signature = pq.get("certificate_signatures", {}).get("verdict")
    cert_public_key = pq.get("certificate_public_keys", {}).get("verdict")
    pq_signature_scheme = bool(pq_summary.get("pq_signature_scheme_accepted"))
    verdict, reasons = classify_readiness(
        tls13=tls13,
        certificate_trust=trust,
        pqc_key_exchange=bool(pq_groups),
        pqc_signature_scheme=pq_signature_scheme,
        pqc_certificate_signature=cert_signature,
        pqc_certificate_public_key=cert_public_key,
    )

    findings = tls.get("findings", []) + http.get("findings", []) + pq.get("findings", [])
    return {
        "target": {"host": host, "port": port, "scheme": "https"},
        "verdict": verdict,
        "verdict_reasons": reasons,
        "summary": {
            "tls13": tls13,
            "certificate_trust": trust,
            "pqc_hybrid_key_exchange": bool(pq_groups),
            "pqc_signature_scheme_accepted": pq_signature_scheme,
            "pqc_certificate_signature": cert_signature,
            "pqc_certificate_public_key": cert_public_key,
            "pki_public_indicators": "certificate chain, hostname and trust-store validation only",
        },
        "tls": tls,
        "cipher_enumeration": ciphers,
        "http": http,
        "post_quantum": pq,
        "tls13_negotiation": matrix,
        "findings": findings,
        "limitations": [
            "External endpoint assessment only: internal CA governance, HSM, issuance, revocation, key inventory and migration plans cannot be verified remotely.",
            "A hybrid key exchange does not make a classical certificate signature or public key post-quantum.",
            "A failed candidate handshake is inconclusive; scanner OpenSSL/provider support, middleboxes and server routing can affect results.",
            "Results describe the tested address and time; load balancers may route subsequent connections to different backends.",
            "Only publicly routable destinations are permitted. Network egress controls are mandatory in Internet-facing deployments.",
        ],
        "scanned_at": tls.get("scanned_at"),
        "readiness_profiles": build_readiness_profiles({
            "verdict": verdict,
            "summary": {
                "tls13": tls13,
                "certificate_trust": trust,
                "pqc_hybrid_key_exchange": bool(pq_groups),
                "pqc_signature_scheme_accepted": pq_signature_scheme,
                "pqc_certificate_signature": cert_signature,
                "pqc_certificate_public_key": cert_public_key,
            },
            "tls": tls,
            "post_quantum": pq,
            "tls13_negotiation": matrix,
        }),
    }


@router.get("/api/public/pqc-statistics")
async def public_pqc_statistics():
    """Expose aggregate-only counters; no scan targets or client identifiers."""
    try:
        return public_statistics()
    except Exception as exc:
        logger.exception("Public PQC statistics storage unavailable")
        raise HTTPException(status_code=503, detail="Le statistiche non sono temporaneamente disponibili.") from exc


@router.post("/api/public/pqc-readiness")
async def public_pqc_readiness(payload: PublicReadinessRequest, request: Request):
    global _QUEUED_SCANS

    # Trust only the TCP peer address; never accept client-supplied forwarding headers.
    client_ip = request.client.host if request.client else 'unknown'
    await enforce_scan_rate_limit(client_ip)

    try:
        host, port = _parse_target(payload.target, payload.port)
        addresses = resolve_public_addresses(host, allow_private_addresses=False, max_addresses=MAX_DNS_ADDRESSES)
        if len(addresses) > MAX_DNS_ADDRESSES:
            raise ScopeError("Il target risolve a troppi indirizzi; scansione rifiutata.")
    except (ValueError, ScopeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Count waiters atomically so no more than MAX_QUEUED_SCANS requests
    # can wait for a scan slot. Active scans are governed by the semaphore.
    async with _QUEUE_LOCK:
        if _QUEUED_SCANS >= MAX_QUEUED_SCANS:
            raise HTTPException(
                status_code=429,
                detail="Coda scansioni piena. Riprova tra poco.",
                headers={"Retry-After": str(SCAN_QUEUE_TIMEOUT_SECONDS)},
            )
        _QUEUED_SCANS += 1

    acquired = False
    try:
        try:
            await asyncio.wait_for(
                _SCAN_LIMIT.acquire(),
                timeout=SCAN_QUEUE_TIMEOUT_SECONDS,
            )
            acquired = True
        except asyncio.TimeoutError as exc:
            raise HTTPException(
                status_code=429,
                detail="Tempo massimo di attesa in coda superato; riprova tra poco.",
                headers={"Retry-After": str(SCAN_QUEUE_TIMEOUT_SECONDS)},
            ) from exc
    finally:
        async with _QUEUE_LOCK:
            _QUEUED_SCANS -= 1

    try:
        try:
            record_scan(outcome="started")
        except Exception:
            logger.exception("Could not persist started PQC scan statistics")
        started = time.monotonic()
        try:
            result = await run_in_threadpool(_scan, host, port)
            try:
                record_scan(outcome="completed", verdict=result.get("verdict"),
                            duration_ms=int((time.monotonic() - started) * 1000))
            except Exception:
                logger.exception("Could not persist aggregate PQC scan statistics")
            return result
        except (ScopeError, OSError, ValueError) as exc:
            try:
                record_scan(outcome="failed")
            except Exception:
                logger.exception("Could not persist failed PQC scan statistics")
            raise HTTPException(status_code=422, detail=f"Scansione non completata: {exc}") from exc
        except Exception as exc:
            try:
                record_scan(outcome="failed")
            except Exception:
                logger.exception("Could not persist failed PQC scan statistics")
            logger.exception("Unexpected public PQC scan failure")
            raise HTTPException(status_code=502, detail="Scansione non completata per un errore interno.") from exc
    finally:
        if acquired:
            _SCAN_LIMIT.release()
