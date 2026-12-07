from __future__ import annotations

from datetime import datetime, timedelta
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.routes.pqc_reports import router
from app.scanning.pqc_assessment import build_readiness_profiles
from app.scanning.certificates import parse_certificate_chain
from app.scanning import tls as tls_scanner


def _scan_result():
    return {
        "target": {"host": "example.com", "port": 443, "scheme": "https"},
        "verdict": "near",
        "verdict_reasons": ["Hybrid key exchange observed; certificate chain remains classical."],
        "summary": {"tls13": True, "certificate_trust": "valid", "pqc_hybrid_key_exchange": True},
        "tls": {"certificate": {"chain_source": "peer_leaf_only", "certificates": [{"subject": "CN=example.com"}]}},
        "post_quantum": {
            "certificate_signatures": {"verdict": "classical_signature_observed", "classical_signature_count": 1},
            "certificate_public_keys": {"verdict": "classical_public_key_observed", "classical_key_count": 1},
        },
        "tls13_negotiation": {
            "key_exchange": {"pq_hybrid_groups": ["X25519MLKEM768"], "results": [{"status": "negotiated"}]},
            "signature_schemes": {"pq_signature_schemes": [], "results": [{"status": "inconclusive"}]},
        },
        "findings": [{"severity": "info", "title": "Classical certificate signature observed", "description": "Migration required."}],
        "limitations": ["External assessment only."],
        "scanned_at": "2026-12-07T10:00:00Z",
    }


def test_profiles_preserve_unknown_and_unassessed_states():
    scan = _scan_result()
    scan["readiness_profiles"] = build_readiness_profiles(scan)
    dimensions = scan["readiness_profiles"]["dimensions"]
    assert dimensions["key_exchange"]["status"] == "confirmed"
    assert dimensions["signature_capability"]["status"] == "inconclusive"
    assert dimensions["crypto_agility"]["status"] == "not_assessed"
    assert scan["readiness_profiles"]["profiles"]["strict_full_pqc"]["status"] == "NEAR"


def test_html_report_escapes_untrusted_scan_text():
    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)
    scan = _scan_result()
    scan["findings"][0]["title"] = "<script>alert(1)</script>"
    response = client.post("/api/public/pqc-readiness/report/html", json={"scan_result": scan})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "&lt;script&gt;" in response.text
    assert "<script>alert(1)</script>" not in response.text
    assert response.headers.get("x-report-sha256")


def test_pdf_report_returns_valid_pdf():
    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)
    response = client.post("/api/public/pqc-readiness/report/pdf", json={"scan_result": _scan_result()})
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content.startswith(b"%PDF-")


def test_report_rejects_missing_verdict():
    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)
    scan = _scan_result()
    del scan["verdict"]
    response = client.post("/api/public/pqc-readiness/report/html", json={"scan_result": scan})
    assert response.status_code == 422

def test_certificate_inventory_includes_pki_extensions_and_key_parameters():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    now = datetime.utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(123456)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com")]), critical=False)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=None, decipher_only=None,
        ), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityInformationAccess([
            x509.AccessDescription(
                AuthorityInformationAccessOID.OCSP,
                x509.UniformResourceIdentifier("http://ocsp.example.test"),
            )
        ]), critical=False)
        .add_extension(x509.CRLDistributionPoints([
            x509.DistributionPoint(
                full_name=[x509.UniformResourceIdentifier("http://crl.example.test/root.crl")],
                relative_name=None, reasons=None, crl_issuer=None,
            )
        ]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    result = parse_certificate_chain([cert.public_bytes(serialization.Encoding.DER)])
    item = result["certificates"][0]
    assert item["basic_constraints"]["ca"] is False
    assert item["key_usage"]["digital_signature"] is True
    assert item["extended_key_usage_oids"] == [ExtendedKeyUsageOID.SERVER_AUTH.dotted_string]
    assert item["authority_information_access"][0]["location"] == "http://ocsp.example.test"
    assert item["crl_distribution_points"] == ["http://crl.example.test/root.crl"]
    assert item["public_key_exponent"] == 65537
    assert item["public_key_bits"] == 2048
    assert result["chain_linkage"] == []

def test_openssl_chain_fallback_is_pinned_to_resolved_address(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    now = datetime.utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(7654321)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=5))
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    calls = []
    monkeypatch.setattr(tls_scanner.shutil, "which", lambda _: "/usr/bin/openssl")
    def fake_run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(stdout=pem + pem, stderr=b"", returncode=0)
    monkeypatch.setattr(tls_scanner.subprocess, "run", fake_run)
    chain = tls_scanner._openssl_peer_chain("example.com", "93.184.216.34", 443, 2.0)
    assert len(chain) == 2
    assert chain[0] == chain[1]
    assert calls[0][calls[0].index("-connect") + 1] == "93.184.216.34:443"
    assert calls[0][calls[0].index("-servername") + 1] == "example.com"
