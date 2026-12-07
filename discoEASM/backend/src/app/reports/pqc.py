"""PQC readiness report serializers (PDF, CSV and XLSX)."""
from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from io import BytesIO, StringIO
from typing import Any
from xml.sax.saxutils import escape

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def _dimensions(result: dict[str, Any]) -> list[dict[str, Any]]:
    matrix = result.get("tls13_negotiation") or result.get("post_quantum", {}).get("tls13_negotiation") or {}
    rows: list[dict[str, Any]] = []
    for dimension, key in (
        ("Key exchange group", "key_exchange"),
        ("Cipher suite", "cipher_suites"),
        ("Signature scheme", "signature_schemes"),
    ):
        for item in matrix.get(key, {}).get("results", []):
            rows.append({
                "dimension": dimension,
                "candidate": item.get("candidate", ""),
                "status": item.get("status", "unknown"),
                "supported": item.get("supported"),
                "reason": item.get("reason", ""),
                "evidence": _json(item.get("diagnostic") or item.get("evidence") or ""),
            })
    return rows


def _summary(result: dict[str, Any]) -> dict[str, Any]:
    pq = result.get("post_quantum") or {}
    kex = pq.get("key_exchange") or {}
    sig = pq.get("certificate_signatures") or {}
    pub = pq.get("certificate_public_keys") or {}
    matrix = result.get("tls13_negotiation") or pq.get("tls13_negotiation") or {}
    pq_matrix = matrix.get("post_quantum_summary") or {}
    return {
        "TLS 1.3 observed": pq.get("tls13_observed", False),
        "PQC key exchange": kex.get("verdict", "unknown"),
        "PQC groups negotiated": ", ".join(pq_matrix.get("pq_key_exchange_groups", []) or kex.get("supported_groups", [])),
        "PQC signature capability": "observed" if pq_matrix.get("pq_signature_scheme_accepted") else "not positively observed",
        "Certificate signature posture": sig.get("verdict", "unknown"),
        "Certificate public-key posture": pub.get("verdict", "unknown"),
        "PQ certificate signatures": sig.get("pq_signature_count", 0),
        "Classical certificate signatures": sig.get("classical_signature_count", 0),
        "Unknown certificate signatures": sig.get("unknown_signature_count", 0),
        "PQ certificate public keys": pub.get("pq_key_count", 0),
        "Classical certificate public keys": pub.get("classical_key_count", 0),
        "Unknown certificate public keys": pub.get("unknown_key_count", 0),
        "Matrix candidates": sum(len(matrix.get(k, {}).get("results", [])) for k in ("key_exchange", "cipher_suites", "signature_schemes")),
        "Matrix negotiated": sum(matrix.get(k, {}).get("confirmed_count", 0) for k in ("key_exchange", "cipher_suites", "signature_schemes")),
        "Matrix inconclusive": sum(matrix.get(k, {}).get("inconclusive_count", 0) for k in ("key_exchange", "cipher_suites", "signature_schemes")),
        "Matrix not testable": sum(matrix.get(k, {}).get("not_testable_count", 0) for k in ("key_exchange", "cipher_suites", "signature_schemes")),
    }


def build_pqc_csv(result: dict[str, Any], scan_id: int, target: str, company_name: str | None = None, company_logo_url: str | None = None) -> bytes:
    output = StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["discoEASM PQC readiness report"])
    writer.writerow(["Scan ID", scan_id])
    writer.writerow(["Target", target])
    if company_name:
        writer.writerow(["Company", company_name])
    if company_logo_url:
        writer.writerow(["Company logo URL", company_logo_url])
    writer.writerow(["Generated at (UTC)", datetime.now(timezone.utc).isoformat()])
    writer.writerow([])
    writer.writerow(["Readiness metric", "Value"])
    for key, value in _summary(result).items():
        writer.writerow([key, value])
    writer.writerow([])
    writer.writerow(["Dimension", "Candidate", "Probe status", "Supported", "Reason", "Evidence"])
    for row in _dimensions(result):
        writer.writerow([row["dimension"], row["candidate"], row["status"], row["supported"], row["reason"], row["evidence"]])
    writer.writerow([])
    writer.writerow(["Certificate chain index", "Fingerprint SHA-256", "Signature algorithm", "Signature OID", "Public key algorithm", "Public key OID"])
    for cert in (result.get("post_quantum") or {}).get("certificate_signatures", {}).get("certificates", []):
        writer.writerow([cert.get("chain_index"), cert.get("fingerprint_sha256"), cert.get("certificate_signature_algorithm"), cert.get("signature_oid"), cert.get("public_key_algorithm"), cert.get("public_key_oid")])
    writer.writerow([])
    writer.writerow(["Limitations"])
    for limitation in (result.get("post_quantum") or {}).get("limitations", []):
        writer.writerow([limitation])
    for limitation in (result.get("tls13_negotiation") or {}).get("limitations", []):
        writer.writerow([limitation])
    return output.getvalue().encode("utf-8-sig")


def build_pqc_xlsx(result: dict[str, Any], scan_id: int, target: str, company_name: str | None = None, company_logo_url: str | None = None) -> bytes:
    wb = Workbook()
    summary = wb.active
    summary.title = "PQC Readiness"
    summary.append(["discoEASM PQC readiness report"])
    summary.append(["Scan ID", scan_id])
    summary.append(["Target", target])
    if company_name:
        summary.append(["Company", company_name])
    if company_logo_url:
        summary.append(["Company logo URL", company_logo_url])
    summary.append(["Generated at (UTC)", datetime.now(timezone.utc).isoformat()])
    summary.append([])
    summary.append(["Readiness metric", "Value"])
    for key, value in _summary(result).items():
        summary.append([key, value])
    matrix = wb.create_sheet("TLS 1.3 Matrix")
    matrix.append(["Dimension", "Candidate", "Probe status", "Supported", "Reason", "Evidence"])
    for row in _dimensions(result):
        matrix.append([row["dimension"], row["candidate"], row["status"], row["supported"], row["reason"], row["evidence"]])
    certs = wb.create_sheet("Certificate Chain")
    certs.append(["Chain index", "Fingerprint SHA-256", "Signature algorithm", "Signature OID", "Public key algorithm", "Public key OID"])
    for cert in (result.get("post_quantum") or {}).get("certificate_signatures", {}).get("certificates", []):
        certs.append([cert.get("chain_index"), cert.get("fingerprint_sha256"), cert.get("certificate_signature_algorithm"), cert.get("signature_oid"), cert.get("public_key_algorithm"), cert.get("public_key_oid")])
    limits = wb.create_sheet("Limitations")
    limits.append(["Limitations and interpretation"])
    for item in (result.get("post_quantum") or {}).get("limitations", []):
        limits.append([item])
    for item in (result.get("tls13_negotiation") or {}).get("limitations", []):
        limits.append([item])
    for ws in wb.worksheets:
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="243B53")
            cell.alignment = Alignment(wrap_text=True, vertical="top")
        for column in ws.columns:
            letter = column[0].column_letter
            max_len = min(max((len(str(c.value or "")) for c in column), default=10) + 2, 72)
            ws.column_dimensions[letter].width = max(14, max_len)
        for row in ws.iter_rows():
            for cell in row:
                cell.alignment = Alignment(vertical="top", wrap_text=True)
    stream = BytesIO()
    wb.save(stream)
    return stream.getvalue()


def build_pqc_pdf(result: dict[str, Any], scan_id: int, target: str, company_name: str | None = None, company_logo_url: str | None = None) -> bytes:
    stream = BytesIO()
    doc = SimpleDocTemplate(stream, pagesize=landscape(A4), rightMargin=14*mm, leftMargin=14*mm, topMargin=14*mm, bottomMargin=14*mm)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], alignment=TA_CENTER, textColor=colors.HexColor("#183B56")))
    styles.add(ParagraphStyle(name="SmallCell", parent=styles["BodyText"], fontSize=7, leading=9))
    story = [
        Paragraph("discoEASM — Post-Quantum Readiness Report", styles["ReportTitle"]),
        Paragraph(f"Scan #{scan_id} · Target: {target}", styles["Normal"]),
        Paragraph(f"Generated: {datetime.now(timezone.utc).isoformat()}", styles["Normal"]),
    ]
    if company_name:
        story.append(Paragraph(escape(company_name), styles["Heading2"]))
    if company_logo_url:
        safe_url = escape(company_logo_url, {'"': "&quot;"})
        story.append(Paragraph(f'<link href="{safe_url}" color="#2563EB">Company logo</link>', styles["Normal"]))
    story.extend([
        Spacer(1, 8*mm),
        Paragraph("Executive summary", styles["Heading2"]),
    ])
    summary_rows = [["Readiness metric", "Observed value"]] + [[k, str(v)] for k, v in _summary(result).items()]
    table = Table(summary_rows, colWidths=[72*mm, 175*mm], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#243B53")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
        ("GRID", (0,0), (-1,-1), .35, colors.HexColor("#CBD5E1")),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("FONTSIZE", (0,0), (-1,-1), 8),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#F1F5F9")]),
    ]))
    story.extend([table, Spacer(1, 6*mm), Paragraph("TLS 1.3 negotiation matrix", styles["Heading2"])])
    matrix_rows = [["Dimension", "Candidate", "Status", "Supported", "Reason"]]
    matrix_rows += [[r["dimension"], r["candidate"], r["status"], str(r["supported"]), r["reason"]] for r in _dimensions(result)]
    matrix_table = Table([[Paragraph(str(c), styles["SmallCell"]) for c in row] for row in matrix_rows], colWidths=[36*mm, 55*mm, 35*mm, 22*mm, 100*mm], repeatRows=1)
    matrix_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#243B53")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("GRID", (0,0), (-1,-1), .3, colors.HexColor("#CBD5E1")),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#F8FAFC")]),
    ]))
    story.extend([matrix_table, Spacer(1, 6*mm), Paragraph("Certificate chain inventory", styles["Heading2"])])
    cert_rows = [["Index", "SHA-256 fingerprint", "Signature", "Signature OID", "Public key", "Public key OID"]]
    for cert in (result.get("post_quantum") or {}).get("certificate_signatures", {}).get("certificates", []):
        cert_rows.append([cert.get("chain_index"), cert.get("fingerprint_sha256"), cert.get("certificate_signature_algorithm"), cert.get("signature_oid"), cert.get("public_key_algorithm"), cert.get("public_key_oid")])
    cert_table = Table([[Paragraph(str(c or ""), styles["SmallCell"]) for c in row] for row in cert_rows], colWidths=[12*mm, 55*mm, 42*mm, 42*mm, 38*mm, 42*mm], repeatRows=1)
    cert_table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#243B53")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.HexColor("#CBD5E1")),("VALIGN",(0,0),(-1,-1),"TOP")]))
    story.append(cert_table)
    story.extend([Spacer(1, 6*mm), Paragraph("Interpretation and limitations", styles["Heading2"])])
    limits = (result.get("post_quantum") or {}).get("limitations", []) + (result.get("tls13_negotiation") or {}).get("limitations", [])
    for item in dict.fromkeys(limits):
        story.append(Paragraph("• " + item, styles["BodyText"]))
    story.extend([Spacer(1, 4*mm), Paragraph("Evidence policy: successful isolated handshakes are positive evidence for the tested endpoint and connection. Failed or unavailable probes are inconclusive/not testable and must not be interpreted as proof of absence.", styles["Italic"])])
    doc.build(story)
    return stream.getvalue()
