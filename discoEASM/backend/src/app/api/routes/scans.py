from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.deps import current_user, ensure_can_contribute, visible_group_ids
from app.core.config import settings
from app.db import get_db
from app.models import Asset, Scan, User
from app.scanning.history import compare_scan_results
from app.scanning.scope import ScanScope, ScopeError
from app.worker.tasks import run_tls_scan
from app.reports.pqc import build_pqc_pdf, build_pqc_csv, build_pqc_xlsx
import re

router = APIRouter(prefix="/scans", tags=["scans"])

def _scan_comparison(scan: Scan, db: Session):
    if scan.status != "completed": return None
    previous = db.scalar(select(Scan).where(Scan.asset_id == scan.asset_id, Scan.status == "completed", Scan.id < scan.id).order_by(Scan.id.desc()).limit(1))
    if previous is None:
        comparison = compare_scan_results(None, scan.result)
        comparison["trend"] = "baseline"
        return {"previous_scan_id": None, **comparison}
    return {"previous_scan_id": previous.id, **compare_scan_results(previous.result, scan.result)}

@router.post("/{asset_id}", status_code=202)
def start_scan(asset_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    ensure_can_contribute(user)
    asset_query = select(Asset).where(Asset.id == asset_id)
    if user.role != "global_admin": asset_query = asset_query.where(Asset.group_id == user.group_id)
    asset = db.scalar(asset_query)
    if not asset: raise HTTPException(404, "Asset not found")
    try: ScanScope.from_csv(settings.allowed_scan_targets, settings.allow_private_scan_targets).authorize(asset.host)
    except ScopeError as exc: raise HTTPException(403, str(exc)) from exc
    scan = Scan(owner_id=user.id, group_id=asset.group_id, asset_id=asset.id, status="queued")
    db.add(scan); db.commit(); db.refresh(scan)
    try:
        task = run_tls_scan.delay(scan.id)
        scan.task_id = task.id
        db.commit()
    except Exception as exc:
        scan.status = "failed"; scan.error = "Queue unavailable"; db.commit()
        raise HTTPException(503, "Scan queue unavailable") from exc
    return {"id": scan.id, "status": scan.status, "task_id": scan.task_id}

@router.get("")
def list_scans(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.scalars(select(Scan).where(Scan.group_id.in_(visible_group_ids(user, db))).order_by(Scan.id.desc()).limit(100)).all()
    return [{"id": s.id, "asset_id": s.asset_id, "status": s.status, "attempts": s.attempts, "error": s.error, "result": s.result, "created_at": s.created_at, "finished_at": s.finished_at, "comparison": _scan_comparison(s, db)} for s in rows]


@router.get("/asset/{asset_id}/history")
def asset_scan_history(asset_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    asset = db.scalar(select(Asset).where(Asset.id == asset_id, Asset.group_id.in_(visible_group_ids(user, db))))
    if not asset:
        raise HTTPException(404, "Asset not found")
    rows = db.scalars(select(Scan).where(Scan.asset_id == asset_id, Scan.group_id.in_(visible_group_ids(user, db))).order_by(Scan.created_at.desc()).limit(100)).all()
    return [{"id": s.id, "status": s.status, "created_at": s.created_at, "finished_at": s.finished_at, "comparison": _scan_comparison(s, db)} for s in rows]

@router.get("/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.group_id.in_(visible_group_ids(user, db))))
    if not scan: raise HTTPException(404, "Scan not found")
    return {"id": scan.id, "asset_id": scan.asset_id, "status": scan.status, "attempts": scan.attempts, "error": scan.error, "result": scan.result, "created_at": scan.created_at, "started_at": scan.started_at, "finished_at": scan.finished_at, "comparison": _scan_comparison(scan, db)}

def _pqc_report_data(scan_id: int, db: Session, user: User):
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.group_id.in_(visible_group_ids(user, db))))
    if not scan: raise HTTPException(404, "Scan not found")
    if scan.status != "completed" or not isinstance(scan.result, dict): raise HTTPException(409, "PQC report is available only after a completed scan")
    asset = db.scalar(select(Asset).where(Asset.id == scan.asset_id, Asset.group_id.in_(visible_group_ids(user, db))))
    if not asset: raise HTTPException(404, "Asset not found")
    result = scan.result
    if not result.get("post_quantum") and not result.get("tls13_negotiation"): raise HTTPException(409, "This scan does not contain PQC readiness evidence")
    target = f"{asset.scheme}://{asset.host}:{asset.port}"
    safe_host = re.sub(r"[^A-Za-z0-9.-]+", "_", asset.host)[:120] or "asset"
    branding = user.include_logo_in_reports and bool(user.company_logo_url)
    company_name = user.company if branding else None
    company_logo_url = user.company_logo_url if branding else None
    return result, target, f"discoeasm-pqc-scan-{scan.id}-{safe_host}", company_name, company_logo_url

@router.get("/{scan_id}/pqc-report.pdf")
def download_pqc_pdf(scan_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    result, target, filename, company_name, company_logo_url = _pqc_report_data(scan_id, db, user)
    return Response(build_pqc_pdf(result, scan_id, target, company_name, company_logo_url), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{filename}.pdf"'})

@router.get("/{scan_id}/pqc-report.csv")
def download_pqc_csv(scan_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    result, target, filename, company_name, company_logo_url = _pqc_report_data(scan_id, db, user)
    return Response(build_pqc_csv(result, scan_id, target, company_name, company_logo_url), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{filename}.csv"'})

@router.get("/{scan_id}/pqc-report.xlsx")
def download_pqc_xlsx(scan_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    result, target, filename, company_name, company_logo_url = _pqc_report_data(scan_id, db, user)
    return Response(build_pqc_xlsx(result, scan_id, target, company_name, company_logo_url), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", headers={"Content-Disposition": f'attachment; filename="{filename}.xlsx"'})
