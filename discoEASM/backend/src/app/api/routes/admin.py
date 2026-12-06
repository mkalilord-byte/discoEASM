from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, HttpUrl
from sqlalchemy import select
from sqlalchemy.orm import Session
from cryptography.fernet import Fernet
import base64
import hashlib
from app.api.deps import current_user
from app.core.config import settings
from app.db import get_db
from app.models import User, Group, IdpConfig
from app.core.security import hash_password

router = APIRouter(prefix="/admin", tags=["admin"])
class RoleUpdate(BaseModel):
    role: str = Field(pattern="^(admin|contributor|viewer)$")
class GroupInput(BaseModel):
    name: str = Field(min_length=2, max_length=120)
class UserInput(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    role: str = Field(pattern="^(admin|contributor|viewer)$")
    group_id: int | None = None
    initial_password: str | None = Field(default=None, min_length=12)
class IdpInput(BaseModel):
    enabled: bool = False
    issuer_url: HttpUrl
    client_id: str = Field(min_length=1, max_length=500)
    client_secret: str | None = None
    scopes: str = "openid profile email"
    auto_provision: bool = True
    default_role: str = Field(default="viewer", pattern="^(contributor|viewer)$")
    default_group_id: int | None = None

def fernet():
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(settings.jwt_secret.encode()).digest()))

def admin_scope(actor: User):
    if actor.role == "global_admin": return None
    if actor.role != "admin" or actor.group_id is None: raise HTTPException(403, "Group administrator access required")
    return actor.group_id

@router.get("/users")
def list_users(db: Session = Depends(get_db), actor: User = Depends(current_user)):
    scope = admin_scope(actor)
    q = select(User).order_by(User.id)
    if scope is not None: q = q.where(User.group_id == scope)
    return [{"id":u.id,"email":u.email,"role":u.role,"group_id":u.group_id,"is_active":u.is_active} for u in db.scalars(q).all()]

@router.post("/users", status_code=201)
def create_user(data: UserInput, db: Session = Depends(get_db), actor: User = Depends(current_user)):
    scope = admin_scope(actor)
    gid = data.group_id if actor.role == "global_admin" else scope
    if gid is None or not db.get(Group, gid): raise HTTPException(422, "A valid group is required")
    email=data.email.strip().lower()
    if db.scalar(select(User).where(User.email == email)): raise HTTPException(409, "User already exists")
    oidc_enabled = db.scalar(select(IdpConfig).where(IdpConfig.enabled.is_(True))) is not None
    if not oidc_enabled and not data.initial_password: raise HTTPException(422,"Set an initial password of at least 12 characters when OIDC is disabled")
    password_hash = hash_password(data.initial_password) if data.initial_password else ""
    user=User(email=email,password_hash=password_hash,role=data.role,group_id=gid,is_active=True)
    db.add(user); db.commit(); db.refresh(user)
    return {"id":user.id,"email":user.email,"role":user.role,"group_id":user.group_id}

@router.patch("/users/{user_id}/role")
def update_role(user_id:int,data:RoleUpdate,db:Session=Depends(get_db),actor:User=Depends(current_user)):
    scope=admin_scope(actor); user=db.get(User,user_id)
    if not user or (scope is not None and user.group_id != scope) or user.role=="global_admin": raise HTTPException(404,"User not found")
    if user.id==actor.id and data.role!="admin": raise HTTPException(400,"Cannot demote the current administrator")
    user.role=data.role; db.commit()
    return {"id":user.id,"email":user.email,"role":user.role}

@router.patch("/users/{user_id}/active")
def set_active(user_id:int,active:bool,db:Session=Depends(get_db),actor:User=Depends(current_user)):
    scope=admin_scope(actor); user=db.get(User,user_id)
    if not user or (scope is not None and user.group_id != scope) or user.role=="global_admin": raise HTTPException(404,"User not found")
    if user.id==actor.id and not active: raise HTTPException(400,"Cannot deactivate the current administrator")
    user.is_active=active; db.commit()
    return {"id":user.id,"is_active":user.is_active}

@router.get("/groups")
def list_groups(db:Session=Depends(get_db),actor:User=Depends(current_user)):
    if actor.role=="global_admin": rows=db.scalars(select(Group).order_by(Group.name)).all()
    elif actor.role=="admin" and actor.group_id: rows=db.scalars(select(Group).where(Group.id==actor.group_id)).all()
    else: raise HTTPException(403,"Administrator access required")
    return [{"id":g.id,"name":g.name} for g in rows]

@router.post("/groups",status_code=201)
def create_group(data:GroupInput,db:Session=Depends(get_db),actor:User=Depends(current_user)):
    if actor.role!="global_admin": raise HTTPException(403,"Only global admin can create groups")
    group=Group(name=data.name.strip()); db.add(group)
    try: db.commit()
    except Exception as exc: db.rollback(); raise HTTPException(409,"Group name already exists") from exc
    db.refresh(group); return {"id":group.id,"name":group.name}

@router.get("/idp")
def get_idp(db:Session=Depends(get_db),actor:User=Depends(current_user)):
    if actor.role!="global_admin": raise HTTPException(403,"Only global admin can configure the identity provider")
    c=db.scalar(select(IdpConfig).limit(1))
    if not c: return {"enabled":False,"issuer_url":"","client_id":"","scopes":"openid profile email","auto_provision":True,"default_role":"viewer","default_group_id":None,"client_secret_configured":False}
    return {"enabled":c.enabled,"issuer_url":c.issuer_url,"client_id":c.client_id,"scopes":c.scopes,"auto_provision":c.auto_provision,"default_role":c.default_role,"default_group_id":c.default_group_id,"client_secret_configured":bool(c.client_secret_encrypted)}

@router.put("/idp")
def save_idp(data:IdpInput,db:Session=Depends(get_db),actor:User=Depends(current_user)):
    if actor.role!="global_admin": raise HTTPException(403,"Only global admin can configure the identity provider")
    if data.auto_provision and data.default_group_id is None: raise HTTPException(422,"Select a default group when automatic provisioning is enabled")
    if data.default_group_id is not None and not db.get(Group,data.default_group_id): raise HTTPException(422,"Default group does not exist")
    c=db.scalar(select(IdpConfig).limit(1))
    if not c: c=IdpConfig(); db.add(c)
    c.enabled=data.enabled; c.issuer_url=str(data.issuer_url).rstrip("/"); c.client_id=data.client_id
    c.scopes=data.scopes; c.auto_provision=data.auto_provision; c.default_role=data.default_role; c.default_group_id=data.default_group_id
    if data.client_secret: c.client_secret_encrypted=fernet().encrypt(data.client_secret.encode()).decode()
    if not c.client_secret_encrypted: raise HTTPException(422,"Client secret is required")
    db.commit()
    return {"enabled":c.enabled,"issuer_url":c.issuer_url,"client_id":c.client_id,"client_secret_configured":True}
