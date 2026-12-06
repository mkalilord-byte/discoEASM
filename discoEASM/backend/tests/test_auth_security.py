from app.core.security import create_access_token, decode_access_token, hash_password, verify_password
import pytest

def test_password_hash_and_verify():
    encoded = hash_password("a-long-test-password-123")
    assert encoded != "a-long-test-password-123"
    assert verify_password("a-long-test-password-123", encoded)
    assert not verify_password("wrong-password", encoded)

def test_short_password_rejected():
    with pytest.raises(ValueError): hash_password("short")

def test_jwt_roundtrip(monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "jwt_secret", "test-only-secret-0123456789-abcdefghijk")
    claims = decode_access_token(create_access_token("42", "viewer"))
    assert claims["sub"] == "42" and claims["role"] == "viewer"
