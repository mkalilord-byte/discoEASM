import json

from fastapi import BackgroundTasks, Depends, FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .auth import ensure_default_admin, get_user_by_username, setup_session, verify_password
from .database import Base, SessionLocal, engine, get_db
from .models import ScanResult, Target
from .scanner import parse_ports, run_scan

Base.metadata.create_all(bind=engine)

app = FastAPI(title="discoASM")
setup_session(app)
templates = Jinja2Templates(directory="templates")


class TargetIn(BaseModel):
    address: str
    ports: str = "80,443"


def _json_load(value, default):
    if not value:
        return default
    try:
        return json.loads(value)
    except Exception:
        return default


def _target_out(t: Target):
    return {"id": t.id, "address": t.address, "ports": t.ports, "created_at": t.created_at.isoformat() if t.created_at else None}


def _scan_out(s: ScanResult):
    return {
        "id": s.id,
        "target_id": s.target_id,
        "target_address": s.target.address if s.target else None,
        "status": s.status,
        "tls_info": _json_load(s.tls_info_json, []),
        "http_headers": _json_load(s.http_headers_json, []),
        "summary": _json_load(s.summary_stats_json, {}),
        "scanned_at": s.scanned_at.isoformat() if s.scanned_at else None,
    }


def _require_user(request: Request, db: Session = Depends(get_db)):
    username = request.session.get("user")
    if not username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    user = get_user_by_username(db, username)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    return user


def _run_scan_bg(target_id: int):
    db = SessionLocal()
    try:
        target = db.query(Target).filter(Target.id == target_id).first()
        if not target:
            return
        run_scan(db, target)
    finally:
        db.close()


@app.on_event("startup")
def on_startup():
    db = SessionLocal()
    try:
        ensure_default_admin(db)
    finally:
        db.close()


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if request.session.get("user"):
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(request, "login.html", {"error": None})


@app.post("/login", response_class=HTMLResponse)
def login_form(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    user = get_user_by_username(db, username)
    if not user or not verify_password(password, user.password_hash):
        return templates.TemplateResponse(request, "login.html", {"error": "Credenziali non valide"}, status_code=401)
    request.session["user"] = user.username
    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/logout")
def logout_post(request: Request):
    request.session.clear()
    return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)):
    username = request.session.get("user")
    if not username or not get_user_by_username(db, username):
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(request, "dashboard.html", {"user": username})


@app.get("/api/targets")
def list_targets(db: Session = Depends(get_db), user=Depends(_require_user)):
    targets = db.query(Target).order_by(Target.id.desc()).all()
    return [_target_out(t) for t in targets]


@app.post("/api/targets", status_code=201)
def create_target(payload: TargetIn, db: Session = Depends(get_db), user=Depends(_require_user)):
    address = (payload.address or "").strip()
    ports = (payload.ports or "").strip() or "80,443"
    if not address:
        raise HTTPException(status_code=400, detail="Address required")
    parsed = parse_ports(ports)
    target = Target(address=address, ports=",".join(str(p) for p in parsed))
    db.add(target)
    db.commit()
    db.refresh(target)
    return _target_out(target)


@app.put("/api/targets/{target_id}")
def update_target(target_id: int, payload: TargetIn, db: Session = Depends(get_db), user=Depends(_require_user)):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    address = (payload.address or "").strip()
    ports = (payload.ports or "").strip() or "80,443"
    if not address:
        raise HTTPException(status_code=400, detail="Address required")
    target.address = address
    target.ports = ",".join(str(p) for p in parse_ports(ports))
    db.commit()
    db.refresh(target)
    return _target_out(target)


@app.delete("/api/targets/{target_id}")
def delete_target(target_id: int, db: Session = Depends(get_db), user=Depends(_require_user)):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    db.delete(target)
    db.commit()
    return {"ok": True}


@app.post("/api/scan/{target_id}")
def start_scan(target_id: int, background_tasks: BackgroundTasks, db: Session = Depends(get_db), user=Depends(_require_user)):
    target = db.query(Target).filter(Target.id == target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    background_tasks.add_task(_run_scan_bg, target.id)
    return {"ok": True, "status": "queued", "target_id": target.id}


@app.get("/api/results")
def list_results(db: Session = Depends(get_db), user=Depends(_require_user)):
    results = db.query(ScanResult).order_by(ScanResult.id.desc()).limit(100).all()
    return [_scan_out(s) for s in results]


@app.get("/api/stats")
def stats(db: Session = Depends(get_db), user=Depends(_require_user)):
    targets = db.query(Target).count()
    scans = db.query(ScanResult).filter(ScanResult.status == "completed").count()
    weak_tls = 0
    missing_headers = 0
    for s in db.query(ScanResult).all():
        summary = _json_load(s.summary_stats_json, {})
        weak_tls += int(summary.get("weak_protocols_found", 0) or 0)
        missing_headers += int(summary.get("missing_headers_total", 0) or 0)
    return {
        "total_targets": targets,
        "completed_scans": scans,
        "weak_tls_alerts": weak_tls,
        "missing_headers": missing_headers,
    }
