import jwt
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.security import decode_access_token
from app.db import get_db
from app.models import User, Group

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/token", auto_error=False)

def current_user(token: str | None = Depends(oauth2_scheme), db: Session = Depends(get_db)) -> User:
    try:
        if not token: raise ValueError("Missing bearer token")
        payload = decode_access_token(token)
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, KeyError, TypeError, ValueError) as exc:
        raise HTTPException(401, "Invalid or expired token", headers={"WWW-Authenticate": "Bearer"}) from exc
    user = db.get(User, user_id)
    if not user or not user.is_active: raise HTTPException(401, "Inactive or unknown user")
    return user

def require_roles(*roles: str):
    def dependency(user: User = Depends(current_user)) -> User:
        if user.role not in roles: raise HTTPException(403, "Insufficient role")
        return user
    return dependency

def is_global_admin(user: User) -> bool: return user.role == "global_admin"

def visible_group_ids(user: User, db: Session) -> list[int]:
    if is_global_admin(user): return list(db.scalars(select(Group.id)).all())
    return [user.group_id] if user.group_id is not None else []

def ensure_can_contribute(user: User):
    if user.role not in {"global_admin", "admin", "contributor"}:
        raise HTTPException(403, "Viewer access is read-only")
