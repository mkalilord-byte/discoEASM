from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.deps import current_user, ensure_can_contribute, visible_group_ids
from app.db import get_db
from app.models import Asset, User
from app.scanning.scope import normalize_host, ScopeError

router = APIRouter(prefix="/assets", tags=["assets"])
class AssetInput(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    host: str
    port: int = Field(default=443, ge=1, le=65535)
    scheme: str = Field(default="https", pattern="^(http|https)$")

@router.post("", status_code=201)
def create_asset(data: AssetInput, db: Session = Depends(get_db), user: User = Depends(current_user)):
    ensure_can_contribute(user)
    if user.group_id is None: raise HTTPException(409, "User must belong to a group")
    try: host = normalize_host(data.host)
    except ScopeError as exc: raise HTTPException(422, str(exc)) from exc
    asset = Asset(owner_id=user.id, group_id=user.group_id, name=data.name, host=host, port=data.port, scheme=data.scheme)
    db.add(asset)
    try: db.commit()
    except Exception as exc:
        db.rollback()
        raise HTTPException(409, "Asset already exists or could not be saved") from exc
    db.refresh(asset)
    return {"id": asset.id, "name": asset.name, "host": asset.host, "port": asset.port, "scheme": asset.scheme, "group_id": asset.group_id}

@router.get("")
def list_assets(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.scalars(select(Asset).where(Asset.group_id.in_(visible_group_ids(user, db))).order_by(Asset.id.desc())).all()
    return [{"id": a.id, "name": a.name, "host": a.host, "port": a.port, "scheme": a.scheme, "group_id": a.group_id} for a in rows]

@router.delete("/{asset_id}", status_code=204)
def delete_asset(asset_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    ensure_can_contribute(user)
    query = select(Asset).where(Asset.id == asset_id)
    if user.role != "global_admin": query = query.where(Asset.group_id == user.group_id)
    asset = db.scalar(query)
    if not asset: raise HTTPException(404, "Asset not found")
    db.delete(asset)
    db.commit()
