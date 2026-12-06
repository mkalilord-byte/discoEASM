from datetime import datetime, timedelta, timezone
import jwt
from pwdlib import PasswordHash
from app.core.config import settings
password_hash = PasswordHash.recommended()
def hash_password(password: str) -> str:
    if len(password) < 12: raise ValueError("Password must contain at least 12 characters")
    return password_hash.hash(password)
def verify_password(password: str, hashed: str) -> bool: return password_hash.verify(password, hashed)
def _validate_secret():
    if len(settings.jwt_secret) < 32 or settings.jwt_secret.startswith("CHANGE"):
        raise RuntimeError("JWT_SECRET must be configured with a unique random value of at least 32 characters")
def create_access_token(subject: str, role: str) -> str:
    _validate_secret()
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": subject, "role": role, "iat": now, "exp": now + timedelta(minutes=settings.access_token_minutes)}, settings.jwt_secret, algorithm=settings.jwt_algorithm)
def decode_access_token(token: str) -> dict:
    _validate_secret()
    return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
