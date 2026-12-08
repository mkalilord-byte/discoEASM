from __future__ import annotations

import socket

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.routes import public_pqc
from app.api.routes.public_pqc import _parse_target, classify_readiness
from app.scanning.scope import ScopeError, resolve_public_addresses
from app.scanning.post_quantum import assess_pq_readiness


@pytest.mark.parametrize(
    ("target", "port", "expected"),
    [
        ("example.com", None, ("example.com", 443)),
        ("https://example.com", None, ("example.com", 443)),
        ("https://example.com:8443", None, ("example.com", 8443)),
        ("example.com", 9443, ("example.com", 9443)),
        ("https://example.com:8443", 8443, ("example.com", 8443)),
    ],
)
def test_parse_target_accepts_hostname_url_and_optional_port(target, port, expected):
    assert _parse_target(target, port) == expected


@pytest.mark.parametrize(
    ("target", "port"),
    [
        ("http://example.com", None),
        ("ftp://example.com", None),
        ("https://user:pass@example.com", None),
        ("https://example.com/path", None),
        ("https://example.com?next=evil", None),
        ("https://example.com:8443", 443),
        ("https://example.com:invalid", None),
        ("https://", None),
    ],
)
def test_parse_target_rejects_unsafe_or_ambiguous_input(target, port):
    with pytest.raises(ValueError):
        _parse_target(target, port)


def test_ready_requires_all_external_pqc_evidence():
    verdict, reasons = classify_readiness(
        tls13=True,
        certificate_trust="valid",
        pqc_key_exchange=True,
        pqc_signature_scheme=True,
        pqc_certificate_signature="pq_signature_observed",
        pqc_certificate_public_key="pq_public_key_observed",
    )
    assert verdict == "ready"
    assert reasons


def test_near_when_tls_and_trust_are_good_and_one_pqc_signal_exists():
    verdict, _ = classify_readiness(
        tls13=True,
        certificate_trust="valid",
        pqc_key_exchange=True,
        pqc_signature_scheme=False,
        pqc_certificate_signature="classical_signature_observed",
        pqc_certificate_public_key="classical_public_key_observed",
    )
    assert verdict == "near"


def test_far_when_tls13_is_missing_even_if_pqc_signal_exists():
    verdict, reasons = classify_readiness(
        tls13=False,
        certificate_trust="valid",
        pqc_key_exchange=True,
        pqc_signature_scheme=True,
        pqc_certificate_signature="pq_signature_observed",
        pqc_certificate_public_key="pq_public_key_observed",
    )
    assert verdict == "far"
    assert any("TLS 1.3" in reason for reason in reasons)


def test_far_when_certificate_trust_is_not_valid():
    verdict, _ = classify_readiness(
        tls13=True,
        certificate_trust="invalid_observed",
        pqc_key_exchange=True,
        pqc_signature_scheme=True,
        pqc_certificate_signature="pq_signature_observed",
        pqc_certificate_public_key="pq_public_key_observed",
    )
    assert verdict == "far"


def _addrinfo(address: str):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sockaddr = (address, 0, 0, 0) if family == socket.AF_INET6 else (address, 0)
    return (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)


def test_dns_resolution_rejects_mixed_public_and_loopback_answers(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [_addrinfo("93.184.216.34"), _addrinfo("127.0.0.1")],
    )
    with pytest.raises(ScopeError):
        resolve_public_addresses("rebind.example", allow_private_addresses=False)


def test_dns_resolution_rejects_private_ipv6_answers(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [_addrinfo("fd00::10")],
    )
    with pytest.raises(ScopeError):
        resolve_public_addresses("internal.example", allow_private_addresses=False)


def test_public_endpoint_returns_scan_result_without_auth(monkeypatch):
    monkeypatch.setattr(public_pqc, "resolve_public_addresses", lambda *a, **k: ["93.184.216.34"])
    monkeypatch.setattr(public_pqc, "_scan", lambda host, port: {
        "target": {"host": host, "port": port, "scheme": "https"},
        "verdict": "far",
        "summary": {"tls13": False},
        "findings": [],
        "limitations": [],
    })
    app = FastAPI()
    app.include_router(public_pqc.router)
    client = TestClient(app)
    response = client.post("/api/public/pqc-readiness", json={"target": "example.com"})
    assert response.status_code == 200
    assert response.json()["verdict"] == "far"
    assert response.json()["target"]["port"] == 443


def test_public_endpoint_rejects_private_dns_before_scan(monkeypatch):
    monkeypatch.setattr(
        public_pqc,
        "resolve_public_addresses",
        lambda *a, **k: (_ for _ in ()).throw(ScopeError("non-public address")),
    )
    app = FastAPI()
    app.include_router(public_pqc.router)
    client = TestClient(app)
    response = client.post("/api/public/pqc-readiness", json={"target": "internal.example"})
    assert response.status_code == 400

def test_dns_resolution_rejects_excessive_address_fanout(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [_addrinfo(f"93.184.216.{n}") for n in range(1, 6)],
    )
    with pytest.raises(ScopeError):
        resolve_public_addresses("large-pool.example", allow_private_addresses=False, max_addresses=4)

def test_rfc9881_mldsa_oid_is_recognized_for_certificate_signature_and_public_key():
    oid = "2.16.840.1.101.3.4.3.18"
    result = assess_pq_readiness(
        {
            "supported_protocols": ["TLSv1.3"],
            "certificate": {
                "certificates": [{
                    "chain_index": 0,
                    "sha256_fingerprint": "test-fingerprint",
                    "signature_oid": oid,
                    "public_key_oid": oid,
                    "public_key_type": "unknown",
                    "signature_hash": "unknown",
                }]
            },
        },
        {"status": "hybrid_group_supported", "supported_groups": ["X25519MLKEM768"]},
    )
    assert result["certificate_signatures"]["verdict"] == "pq_signature_observed"
    assert result["certificate_public_keys"]["verdict"] == "pq_public_key_observed"


def test_mixed_pqc_and_classical_certificate_chain_is_partial_evidence():
    mldsa_oid = "2.16.840.1.101.3.4.3.18"
    result = assess_pq_readiness(
        {
            "supported_protocols": ["TLSv1.3"],
            "certificate": {"certificates": [
                {
                    "chain_index": 0, "sha256_fingerprint": "pq-leaf",
                    "signature_oid": "1.2.840.113549.1.1.11",
                    "public_key_oid": mldsa_oid, "public_key_type": "unknown",
                    "signature_hash": "sha256",
                },
                {
                    "chain_index": 1, "sha256_fingerprint": "classical-root",
                    "signature_oid": "1.2.840.113549.1.1.11",
                    "public_key_oid": "1.2.840.113549.1.1.1",
                    "public_key_type": "RSA", "signature_hash": "sha256",
                },
            ]},
        },
        {"status": "hybrid_group_supported", "supported_groups": ["X25519MLKEM768"]},
    )
    assert result["certificate_public_keys"]["verdict"] == "mixed_pq_and_classical_observed"
    assert result["certificate_signatures"]["verdict"] == "classical_signature_observed"


@pytest.mark.asyncio
async def test_scan_rate_limit_blocks_fourth_request_in_one_minute():
    key = "test-rate-limit-scan"
    public_pqc._SCAN_REQUESTS_BY_IP.pop(key, None)
    for _ in range(3):
        await public_pqc.enforce_scan_rate_limit(key)
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as exc:
        await public_pqc.enforce_scan_rate_limit(key)
    assert exc.value.status_code == 429
    assert exc.value.headers["Retry-After"]


@pytest.mark.asyncio
async def test_scan_rate_limit_blocks_after_twenty_requests_in_one_hour():
    key = "test-rate-limit-hour"
    public_pqc._SCAN_REQUESTS_BY_IP[key] = [public_pqc.time.monotonic() - 61] * 20
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as exc:
        await public_pqc.enforce_scan_rate_limit(key)
    assert exc.value.status_code == 429


@pytest.mark.asyncio
async def test_report_rate_limit_blocks_eleventh_export_in_one_minute():
    key = "report:test-rate-limit-export"
    public_pqc._SCAN_REQUESTS_BY_IP.pop(key, None)
    for _ in range(10):
        await public_pqc.enforce_report_rate_limit("test-rate-limit-export")
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as exc:
        await public_pqc.enforce_report_rate_limit("test-rate-limit-export")
    assert exc.value.status_code == 429
