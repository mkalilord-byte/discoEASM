from datetime import datetime, timezone
from celery import shared_task
from app.db import SessionLocal
from app.models import Asset, Finding, Scan
from app.core.config import settings
from app.scanning.full_scan import scan_authorized_security
@shared_task(bind=True, name="app.worker.tasks.run_tls_scan", autoretry_for=(OSError, TimeoutError), retry_backoff=True, retry_kwargs={"max_retries": settings.scan_max_retries})
def run_tls_scan(self, scan_id: int):
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if not scan or scan.status == "completed": return
        asset = db.get(Asset, scan.asset_id)
        if not asset:
            scan.status = "failed"; scan.error = "Asset not found"; scan.finished_at = datetime.now(timezone.utc); db.commit(); return
        scan.status = "running"; scan.started_at = datetime.now(timezone.utc); scan.attempts += 1; db.commit()
        try:
            result = scan_authorized_security(asset.host, asset.port, asset.scheme)
            scan.result = result; scan.status = "completed"
            db.query(Finding).filter(Finding.scan_id == scan.id).delete(synchronize_session=False)
            for item in result.get("findings", []):
                db.add(Finding(scan_id=scan.id, finding_key=item["id"], title=item["title"], severity=item["severity"], confidence=item["confidence"], evidence=item.get("evidence", {}), description=item.get("description", "")))
        except Exception as exc:
            scan.status = "failed"; scan.error = type(exc).__name__; raise
        finally:
            scan.finished_at = datetime.now(timezone.utc); db.commit()
        return {"scan_id": scan.id, "status": scan.status}
    finally: db.close()
