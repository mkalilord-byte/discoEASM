import pytest

from app.core import config
from app.scanning import tls
from app.scanning.scope import ScopeError


def test_authorized_tls_requires_explicit_allowlist(monkeypatch):
    monkeypatch.setattr(config.settings, "allowed_scan_targets", "")
    with pytest.raises(ScopeError):
        tls.scan_authorized_tls("example.com", 443)


def test_authorized_tls_uses_allowlist_and_private_policy(monkeypatch):
    monkeypatch.setattr(config.settings, "allowed_scan_targets", "example.com")
    monkeypatch.setattr(config.settings, "allow_private_scan_targets", False)
    calls = {}

    def fake_probe(host, port, timeout, allow_private_addresses):
        calls.update(host=host, port=port, timeout=timeout, allow_private=allow_private_addresses)
        return {"status": "probed"}

    monkeypatch.setattr(tls, "scan_tls_posture", fake_probe)
    assert tls.scan_authorized_tls("api.example.com", 8443, timeout=2.0) == {"status": "probed"}
    assert calls == {"host": "api.example.com", "port": 8443, "timeout": 2.0, "allow_private": False}


def test_authorized_tls_rejects_out_of_scope_target(monkeypatch):
    monkeypatch.setattr(config.settings, "allowed_scan_targets", "example.com")
    with pytest.raises(ScopeError):
        tls.scan_authorized_tls("attacker.invalid", 443)
