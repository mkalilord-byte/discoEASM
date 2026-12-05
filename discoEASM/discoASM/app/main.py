import json

from fastapi import BackgroundTasks, Depends, FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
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


def _pdf_text(value):
    text = "" if value is None else str(value)
    for source, target in (
        ("\u2013", "-"),
        ("\u2014", "-"),
        ("\u2018", "'"),
        ("\u2019", "'"),
        ("\u201c", '"'),
        ("\u201d", '"'),
        ("\u2026", "..."),
    ):
        text = text.replace(source, target)
    return text.encode("latin-1", "replace").decode("latin-1")


def _pdf_fit(pdf, text, width):
    text = _pdf_text(text)
    available = width - 2
    if pdf.get_string_width(text) <= available:
        return text
    while text and pdf.get_string_width(text + "...") > available:
        text = text[:-1]
    return text + "..."


def _pdf_table(pdf, headers, rows, widths):
    pdf.set_font("Helvetica", "B", 8)
    pdf.set_fill_color(226, 232, 240)
    pdf.set_text_color(15, 23, 42)
    for header, width in zip(headers, widths):
        pdf.cell(width, 6, _pdf_text(header), border=1, fill=True)
    pdf.ln()
    pdf.set_font("Helvetica", "", 8)
    for row in rows:
        if pdf.get_y() + 5.5 > pdf.h - pdf.b_margin - 5:
            pdf.add_page()
            pdf.set_font("Helvetica", "B", 8)
            pdf.set_fill_color(226, 232, 240)
            for header, width in zip(headers, widths):
                pdf.cell(width, 6, _pdf_text(header), border=1, fill=True)
            pdf.ln()
            pdf.set_font("Helvetica", "", 8)
        for value, width in zip(row, widths):
            pdf.cell(width, 5.5, _pdf_fit(pdf, value, width), border=1)
        pdf.ln()


def _build_scan_pdf(scan):
    from fpdf import FPDF

    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    summary = scan.get("summary") or {}
    grade = summary.get("grade") or "-"
    score = summary.get("score")
    reasons = summary.get("grade_reasons") or []

    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 10, _pdf_text("Report di Sicurezza discoASM"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(100, 116, 139)
    pdf.cell(0, 5, _pdf_text("Analisi TLS, cipher suite, certificato e header HTTP"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)

    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(35, 6, "Target", new_x="RIGHT", new_y="TOP")
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, _pdf_text(scan.get("target_address") or "-"), new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(35, 6, "Data scan", new_x="RIGHT", new_y="TOP")
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, _pdf_text(scan.get("scanned_at") or "-"), new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(35, 6, "Rating", new_x="RIGHT", new_y="TOP")
    pdf.set_font("Helvetica", "B", 14)
    if grade in ("A", "B"):
        pdf.set_text_color(22, 163, 74)
    elif grade in ("C", "D", "E", "F"):
        pdf.set_text_color(202, 138, 4)
    else:
        pdf.set_text_color(220, 38, 38)
    score_text = f"{grade} ({score}/100)" if score is not None else str(grade)
    pdf.cell(0, 7, _pdf_text(score_text), new_x="LMARGIN", new_y="NEXT")
    pdf.set_text_color(15, 23, 42)

    if reasons:
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(0, 5, "Motivazioni", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9)
        for reason in reasons:
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(pdf.epw, 4.5, _pdf_text(f"- {reason}"))
    pdf.ln(4)

    cipher_rows = []
    for tls_result in scan.get("tls_info") or []:
        host_port = f"{tls_result.get('host')}:{tls_result.get('port')}"
        protocols = tls_result.get("protocols") or []
        if not protocols:
            cipher_rows.append([host_port, "-", "-", "Nessun TLS"])
            continue
        for record in protocols:
            version = record.get("version") or "-"
            ciphers = record.get("ciphers") or []
            if not ciphers:
                cipher_rows.append([host_port, version, "-", "Supportato"])
            for cipher in ciphers:
                bit_strength = cipher.get("bit_strength")
                cipher_rows.append(
                    [
                        host_port,
                        f"{version} {cipher.get('name') or '-'}",
                        str(bit_strength) if bit_strength is not None else "-",
                        cipher.get("rating") or "-",
                    ]
                )
    if not cipher_rows:
        cipher_rows = [["-", "Nessuna cipher enumerata", "-", "-"]]

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 7, "Protocolli e Cipher Suite", new_x="LMARGIN", new_y="NEXT")
    _pdf_table(
        pdf,
        ("Host:Porta", "Protocollo / Cipher Suite", "Bit", "Giudizio"),
        cipher_rows,
        (35, 110, 15, 30),
    )
    pdf.ln(5)

    vulnerability_rows = []
    seen_vulnerabilities = set()
    for tls_result in scan.get("tls_info") or []:
        for vulnerability in tls_result.get("vulnerabilities") or []:
            name = vulnerability.get("name") or "-"
            if name in seen_vulnerabilities:
                continue
            seen_vulnerabilities.add(name)
            vulnerability_rows.append(
                [
                    name,
                    vulnerability.get("cve") or "-",
                    vulnerability.get("severity") or "-",
                    "VULNERABILE" if vulnerability.get("vulnerable") else "SICURO",
                ]
            )
    if not vulnerability_rows:
        vulnerability_rows = [["-", "-", "-", "Nessun dato"]]

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 7, "Vulnerabilità TLS Note", new_x="LMARGIN", new_y="NEXT")
    _pdf_table(
        pdf,
        ("Nome", "CVE", "Severità", "Stato"),
        vulnerability_rows,
        (70, 45, 30, 45),
    )
    pdf.ln(5)

    certificate = None
    for tls_result in scan.get("tls_info") or []:
        candidate = tls_result.get("certificate") or {}
        if candidate.get("available"):
            certificate = candidate
            break

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 7, "Certificato", new_x="LMARGIN", new_y="NEXT")
    if certificate:
        subject_alt_names = certificate.get("subject_alt_names") or []
        san_text = ", ".join(
            str(item.get("value")) for item in subject_alt_names[:8] if item.get("value")
        )
        cert_rows = [
            ["Subject", certificate.get("subject_text") or "-"],
            ["Issuer", certificate.get("issuer_text") or "-"],
            ["Valido da", certificate.get("not_before") or "-"],
            ["Valido fino", certificate.get("not_after") or "-"],
            ["Giorni alla scadenza", certificate.get("expires_in_days")],
            ["Scaduto", "Si" if certificate.get("expired") else "No"],
            ["Serial number", certificate.get("serial_number") or "-"],
            ["Subject Alt Names", san_text or "-"],
        ]
    else:
        cert_rows = [["Stato", "Certificato non disponibile"]]
    _pdf_table(pdf, ("Campo", "Valore"), cert_rows, (45, 145))
    pdf.ln(5)

    header_rows = []
    for http_result in scan.get("http_headers") or []:
        if not http_result.get("reachable"):
            continue
        host_port = f"{http_result.get('host')}:{http_result.get('port')}"
        for header, detail in (http_result.get("headers") or {}).items():
            header_rows.append(
                [
                    host_port,
                    header,
                    "Presente" if detail.get("present") else "Mancante",
                    detail.get("value") or "-",
                ]
            )
    if not header_rows:
        header_rows = [["-", "-", "-", "Nessun servizio HTTP raggiungibile"]]

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 7, "Header HTTP", new_x="LMARGIN", new_y="NEXT")
    _pdf_table(
        pdf,
        ("Host:Porta", "Header", "Stato", "Valore"),
        header_rows,
        (35, 55, 20, 80),
    )

    return bytes(pdf.output())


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


@app.get("/api/results/{result_id}/pdf")
def result_pdf(result_id: int, db: Session = Depends(get_db), user=Depends(_require_user)):
    scan = db.query(ScanResult).filter(ScanResult.id == result_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Result not found")
    pdf_bytes = _build_scan_pdf(_scan_out(scan))
    filename = f"discoASM_report_{result_id}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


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
