from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.routes.pqc_reports import router
from app.scanning.pqc_assessment import build_readiness_profiles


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
