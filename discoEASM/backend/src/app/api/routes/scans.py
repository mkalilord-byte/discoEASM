from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.deps import current_user
from app.core.config import settings
from app.db import get_db
from app.models import Asset, Scan, User
from app.scanning.scope import ScanScope, ScopeError
from app.worker.tasks import run_tls_scan
router = APIRouter(prefix="/scans", tags=["scans"])
@router.post("/{asset_id}", status_code=202)
def start_scan(asset_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    asset = db.scalar(select(Asset).where(Asset.id == asset_id, Asset.owner_id == user.id))
    if not asset: raise HTTPException(404, "Asset not found")
    try: ScanScope.from_csv(settings.allowed_scan_targets, settings.allow_private_scan_targets).authorize(asset.host)
    except ScopeError as exc: raise HTTPException(403, str(exc)) from exc
    scan = Scan(owner_id=user.id, asset_id=asset.id, status="queued"); db.add(scan); db.commit(); db.refresh(scan)
    try: task = run_tls_scan.delay(scan.id); scan.task_id = task.id; db.commit()
    except Exception as exc:
        scan.status = "failed"; scan.error = "Queue unavailable"; db.commit(); raise HTTPException(503, "Scan queue unavailable") from exc
    return {"id": scan.id, "status": scan.status, "task_id": scan.task_id}
@router.get("")
def list_scans(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.scalars(select(Scan).where(Scan.owner_id == user.id).order_by(Scan.id.desc()).limit(100)).all()
    return [{"id": s.id, "asset_id": s.asset_id, "status": s.status, "attempts": s.attempts, "error": s.error, "result": s.result, "created_at": s.created_at} for s in rows]
@router.get("/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.owner_id == user.id))
    if not scan: raise HTTPException(404, "Scan not found")
    return {"id": scan.id, "asset_id": scan.asset_id, "status": scan.status, "attempts": scan.attempts, "error": scan.error, "result": scan.result, "created_at": scan.created_at, "started_at": scan.started_at, "finished_at": scan.finished_at}
