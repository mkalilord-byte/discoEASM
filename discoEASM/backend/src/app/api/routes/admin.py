from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import select
from app.api.deps import require_roles
from app.db import get_db
from app.models import User
router = APIRouter(prefix="/admin", tags=["admin"])
class RoleUpdate(BaseModel):
    role: str = Field(pattern="^(admin|operator|viewer)$")
@router.get("/users")
def list_users(db: Session = Depends(get_db), admin: User = Depends(require_roles("admin"))):
    users = db.scalars(select(User).order_by(User.id)).all()
    return [{"id": user.id, "email": user.email, "role": user.role, "is_active": user.is_active} for user in users]

@router.patch("/users/{user_id}/role")
def update_role(user_id: int, data: RoleUpdate, db: Session = Depends(get_db), admin: User = Depends(require_roles("admin"))):
    user = db.get(User, user_id)
    if not user: raise HTTPException(404, "User not found")
    if user.id == admin.id and data.role != "admin": raise HTTPException(400, "Cannot demote the current administrator")
    user.role = data.role; db.commit()
    return {"id": user.id, "email": user.email, "role": user.role}
@router.patch("/users/{user_id}/active")
def set_active(user_id: int, active: bool, db: Session = Depends(get_db), admin: User = Depends(require_roles("admin"))):
    user = db.get(User, user_id)
    if not user: raise HTTPException(404, "User not found")
    if user.id == admin.id and not active: raise HTTPException(400, "Cannot deactivate the current administrator")
    user.is_active = active; db.commit()
    return {"id": user.id, "is_active": user.is_active}
