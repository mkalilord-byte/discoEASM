from app.core.config import settings
from app.scanning import full_scan

def test_http_asset_does_not_run_tls_probes(monkeypatch):
    monkeypatch.setattr(settings, "allowed_scan_targets", "example.com")
    monkeypatch.setattr(settings, "allow_private_scan_targets", False)
    monkeypatch.setattr(full_scan, "scan_http_headers", lambda *args, **kwargs: {"findings": []})
    monkeypatch.setattr(full_scan, "scan_tls_posture", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("TLS should not run for HTTP")))
    monkeypatch.setattr(full_scan, "enumerate_tls12_ciphers", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("Cipher scan should not run for HTTP")))
    result = full_scan.scan_authorized_security("example.com", 80, "http")
    assert result["tls"]["skipped"] is True
    assert result["cipher_enumeration"]["skipped"] is True
    assert result["coverage"]["http_security_headers"] is True
