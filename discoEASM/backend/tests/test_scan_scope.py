import pytest
from app.scanning.scope import ScanScope, ScopeError, normalize_host

def test_normalize_hostname_and_ip():
    assert normalize_host("Example.COM.") == "example.com"
    assert normalize_host("192.0.2.10") == "192.0.2.10"

def test_reject_url_in_host_field():
    with pytest.raises(ScopeError):
        normalize_host("https://example.com/path")

def test_empty_allowlist_denies_scans():
    with pytest.raises(ScopeError):
        ScanScope(()).authorize("example.com")

def test_allowlist_requires_exact_or_subdomain_match():
    scope = ScanScope(("example.com",))
    assert scope.authorize("api.example.com") == "api.example.com"
    with pytest.raises(ScopeError):
        scope.authorize("notexample.com")

def test_cidr_allowlist():
    scope = ScanScope(("192.0.2.0/24",), allow_private_addresses=True)
    assert scope.authorize("192.0.2.12") == "192.0.2.12"


def test_from_csv_accepts_cidr_entries():
    scope = ScanScope.from_csv("192.0.2.0/24", allow_private_addresses=True)
    assert scope.authorize("192.0.2.12") == "192.0.2.12"


def test_special_use_addresses_remain_blocked_in_private_mode(monkeypatch):
    import socket
    from app.scanning.scope import resolve_public_addresses, ScopeError
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))])
    with pytest.raises(ScopeError):
        resolve_public_addresses("localhost", allow_private_addresses=True)
