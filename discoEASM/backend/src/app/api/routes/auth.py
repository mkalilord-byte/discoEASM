from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.deps import current_user
from app.core.security import create_access_token, hash_password, verify_password
from app.db import get_db
from app.models import User
router = APIRouter(prefix="/auth", tags=["auth"])
class RegisterInput(BaseModel):
    email: EmailStr
    password: str
@router.post("/register", status_code=201)
def register(data: RegisterInput, db: Session = Depends(get_db)):
    email = str(data.email).lower()
    if db.scalar(select(User).where(User.email == email)): raise HTTPException(409, "Account already exists")
    try: user = User(email=email, password_hash=hash_password(data.password), role="viewer")
    except ValueError as exc: raise HTTPException(422, str(exc)) from exc
    db.add(user); db.commit(); db.refresh(user)
    return {"id": user.id, "email": user.email, "role": user.role}
@router.post("/token")
def login(form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == form.username.lower()))
    if not user or not user.is_active or not verify_password(form.password, user.password_hash): raise HTTPException(401, "Incorrect email or password", headers={"WWW-Authenticate": "Bearer"})
    return {"access_token": create_access_token(str(user.id), user.role), "token_type": "bearer"}
@router.get("/me")
def me(user: User = Depends(current_user)): return {"id": user.id, "email": user.email, "role": user.role}
