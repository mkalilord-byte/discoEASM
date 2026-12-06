import socket
from app.scanning import tls

def test_failed_tls_handshake_is_inconclusive_not_unsupported(monkeypatch):
    monkeypatch.setattr(tls, "resolve_public_addresses", lambda host, allow_private: ["203.0.113.10"])
    monkeypatch.setattr(tls, "TLS_VERSIONS", (("TLSv1.2", tls.ssl.TLSVersion.TLSv1_2),))
    def fail_connect(*args, **kwargs):
        raise TimeoutError("simulated timeout")
    monkeypatch.setattr(tls.socket, "create_connection", fail_connect)
    result = tls.scan_tls_posture("example.test", 443, timeout=1.0)
    protocol = result["protocols"][0]
    assert protocol["supported"] is None
    assert protocol["status"] == "inconclusive"
    assert protocol["reason"] == "handshake_failed"
    assert result["supported_protocols"] == []
