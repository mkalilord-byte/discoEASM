"""Safe HTML and PDF export for PQC scan evidence."""
from __future__ import annotations

import hashlib
import html
import json
import re
from datetime import datetime, timezone
from io import BytesIO
from typing import Any
from xml.sax.saxutils import escape

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Preformatted, PageBreak
)

from app.api.routes.public_pqc import enforce_report_rate_limit

router = APIRouter(tags=["pqc-reports"])
MAX_REPORT_BYTES = 512 * 1024


class ReportRequest(BaseModel):
    scan_result: dict[str, Any] = Field()
    include_full_evidence: bool = False


def _canonical(scan: dict[str, Any]) -> tuple[str, str]:
    try:
        raw = json.dumps(scan, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="Risultato scansione non serializzabile.") from exc
    if len(raw.encode("utf-8")) > MAX_REPORT_BYTES:
        raise HTTPException(status_code=413, detail="Report troppo grande.")
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return raw, digest


def _validate(scan: dict[str, Any]) -> tuple[str, str, str]:
    target = scan.get("target")
    verdict = scan.get("verdict")
    if not isinstance(target, dict) or not isinstance(target.get("host"), str):
        raise HTTPException(status_code=422, detail="Il risultato non contiene un target valido.")
    if verdict not in ("ready", "near", "far"):
        raise HTTPException(status_code=422, detail="Il risultato non contiene un verdetto valido.")
    host = re.sub(r"[^A-Za-z0-9._-]", "_", target["host"])[:180] or "scan"
    return host, verdict.upper(), target["host"]


def _html_document(scan: dict[str, Any], digest: str, generated: str, include_full_evidence: bool = False) -> str:
    _, verdict, display_host = _validate(scan)
    summary = scan.get("summary") if isinstance(scan.get("summary"), dict) else {}
    profiles = scan.get("readiness_profiles") if isinstance(scan.get("readiness_profiles"), dict) else {}
    dimensions = profiles.get("dimensions") if isinstance(profiles.get("dimensions"), dict) else {}
    profile_items = profiles.get("profiles") if isinstance(profiles.get("profiles"), dict) else {}
    esc = lambda value: html.escape(str(value), quote=True)
    profile_rows = "".join(
        f"<tr><th>{esc(name.replace('_', ' ').title())}</th><td>{esc(item.get('status', 'unknown'))}</td><td>{esc(item.get('description', ''))}</td></tr>"
        for name, item in profile_items.items() if isinstance(item, dict)
    )
    findings = scan.get("findings") if isinstance(scan.get("findings"), list) else []
    reasons = scan.get("verdict_reasons") if isinstance(scan.get("verdict_reasons"), list) else []
    rows = "".join(
        f"<tr><th>{esc(key.replace('_', ' ').title())}</th><td>{esc(value)}</td></tr>"
        for key, value in summary.items()
    )
    dimension_rows = "".join(
        f"<tr><th>{esc(name.replace('_', ' ').title())}</th><td>{esc(item.get('status', 'unknown'))}</td><td>{esc('; '.join(map(str, item.get('evidence', []))))}</td></tr>"
        for name, item in dimensions.items() if isinstance(item, dict)
    )
    finding_items = "".join(
        f"<li><strong>{esc(item.get('severity', 'info')).upper()}</strong> — {esc(item.get('title', item.get('id', 'Finding')))}: {esc(item.get('description', ''))}</li>"
        for item in findings if isinstance(item, dict)
    ) or "<li>Nessun finding restituito.</li>"
    reason_items = "".join(f"<li>{esc(item)}</li>" for item in reasons) or "<li>Nessuna motivazione aggiuntiva.</li>"
    raw_json = esc(json.dumps(scan, ensure_ascii=False, indent=2, sort_keys=True, default=str)) if include_full_evidence else ""
    evidence_section = ("<section><h2>Full technical evidence</h2><details open><summary>Machine-readable scan result</summary><pre>" + raw_json + "</pre></details></section>") if include_full_evidence else ""
    return f"""<!doctype html>
<html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>PQC Readiness Report — {esc(display_host)}</title>
<style>
:root{{color-scheme:light;--ink:#17212b;--muted:#526171;--line:#dce3e9;--panel:#f4f7fa;--accent:#245b78}}
*{{box-sizing:border-box}}body{{margin:0;background:#eef2f5;color:var(--ink);font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif}}
main{{max-width:1000px;margin:32px auto;padding:36px;background:white;box-shadow:0 8px 32px #17212b14}}
header{{border-bottom:3px solid var(--accent);padding-bottom:22px}}.eyebrow{{letter-spacing:.12em;color:var(--muted);font-size:12px;font-weight:700}}
h1{{font-size:32px;margin:8px 0}}h2{{margin-top:30px;font-size:20px}}.verdict{{display:inline-block;padding:8px 18px;border-radius:6px;background:#e8eef3;font-weight:800;font-size:22px}}
.meta{{color:var(--muted);font-size:13px}}table{{width:100%;border-collapse:collapse;margin:12px 0 24px}}th,td{{text-align:left;padding:10px;border-bottom:1px solid var(--line);vertical-align:top}}th{{width:30%;color:var(--muted)}}section{{margin-top:26px}}.notice{{background:var(--panel);padding:16px;border-left:4px solid var(--accent);font-size:13px}}
pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--panel);padding:16px;border-radius:6px;font-size:11px}}li{{margin:7px 0}}footer{{border-top:1px solid var(--line);margin-top:30px;padding-top:16px;color:var(--muted);font-size:12px}}
@media print{{body{{background:white}}main{{margin:0;max-width:none;box-shadow:none;padding:12mm}}pre{{white-space:pre-wrap}}}}
</style></head><body><main>
<header><div class="eyebrow">I’MPQCREADY · POST-QUANTUM CRYPTOGRAPHY</div><h1>PQC Readiness Assessment</h1>
<p>{esc(display_host)} · Port {esc(scan.get('target', {}).get('port', '443'))}</p>
<div class="verdict">{esc(verdict)}</div><p class="meta">Scanned: {esc(scan.get('scanned_at', 'unknown'))} · Report generated: {esc(generated)}</p></header>
<section><h2>Executive summary</h2><table>{rows}</table><h3>Verdict rationale</h3><ul>{reason_items}</ul></section>
<section><h2>Readiness profiles</h2><table><tr><th>Profile</th><th>Status</th><th>Meaning</th></tr>{profile_rows}</table>
<table><tr><th>Dimension</th><th>Status</th><th>Evidence</th></tr>{dimension_rows}</table></section>
<section><h2>Findings</h2><ul>{finding_items}</ul></section>
{evidence_section}
<section class="notice"><strong>Assessment limitations.</strong> This report records a point-in-time external assessment. It is not a certification or attestation of internal PKI, CA governance, HSM controls, issuance/revocation processes or crypto agility. Failed probes are not proof of algorithm absence. A hybrid key exchange does not make classical certificate signatures or public keys post-quantum.</section>
<footer>Evidence SHA-256: {esc(digest)}<br>Generated by I’mPQCready. Client-submitted scan data is not cryptographically attested by this export service.</footer>
</main></body></html>"""


def _pdf_document(scan: dict[str, Any], digest: str, generated: str, include_full_evidence: bool = False) -> bytes:
    _validate(scan)
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=17*mm, leftMargin=17*mm, topMargin=16*mm, bottomMargin=16*mm, title="PQC Readiness Assessment", author="I’mPQCready")
    styles = getSampleStyleSheet()
    navy = colors.HexColor("#101b2c")
    accent = colors.HexColor("#c9f36a")
    muted = colors.HexColor("#607086")
    styles.add(ParagraphStyle(name="CoverTitle", parent=styles["Title"], alignment=TA_LEFT, textColor=colors.white, fontSize=23, leading=27, spaceAfter=5))
    styles.add(ParagraphStyle(name="CoverMeta", parent=styles["BodyText"], textColor=colors.HexColor("#d4dfeb"), fontSize=9, leading=13))
    styles.add(ParagraphStyle(name="Verdict", parent=styles["Heading1"], alignment=TA_CENTER, textColor=accent, fontSize=18, leading=22))
    styles.add(ParagraphStyle(name="Small", parent=styles["BodyText"], fontSize=8, leading=11, textColor=muted))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], textColor=colors.HexColor("#245b78"), fontSize=14, leading=18, spaceBefore=15, spaceAfter=8, keepWithNext=True))
    styles.add(ParagraphStyle(name="Cell", parent=styles["BodyText"], fontSize=8, leading=11, wordWrap="CJK"))
    styles.add(ParagraphStyle(name="BodyCompact", parent=styles["BodyText"], fontSize=9, leading=13, spaceAfter=4))
    story = []
    _, verdict, display_host = _validate(scan)
    verdict_color = {"READY": colors.HexColor("#dff5b0"), "NEAR": colors.HexColor("#d9f3f1"), "FAR": colors.HexColor("#f8e6d3")}[verdict]
    cover = Table([[Paragraph("I’MPQCREADY  /  POST-QUANTUM CRYPTOGRAPHY", styles["CoverMeta"]),
                    Paragraph(verdict, ParagraphStyle("CoverVerdict", parent=styles["Verdict"], textColor=accent))],
                   [Paragraph("PQC Readiness Assessment", styles["CoverTitle"]),
                    Paragraph("EXTERNAL ASSESSMENT", ParagraphStyle("CoverTag", parent=styles["CoverMeta"], alignment=TA_CENTER))],
                   [Paragraph(f"<b>{escape(display_host)}</b> · Port {escape(str(scan.get('target', {}).get('port', '443')))}<br/>Scanned: {escape(str(scan.get('scanned_at', 'unknown')))}<br/>Report generated: {escape(generated)}", styles["CoverMeta"]), ""]], colWidths=[116*mm,54*mm])
    cover.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,-1),navy),("BOX",(0,0),(-1,-1),0,navy),("SPAN",(0,2),(1,2)),("VALIGN",(0,0),(-1,-1),"MIDDLE"),("LEFTPADDING",(0,0),(-1,-1),13),("RIGHTPADDING",(0,0),(-1,-1),13),("TOPPADDING",(0,0),(-1,-1),10),("BOTTOMPADDING",(0,0),(-1,-1),10)]))
    story += [cover, Spacer(1, 7*mm)]
    summary = scan.get("summary") if isinstance(scan.get("summary"), dict) else {}
    data = [[Paragraph("<b>Indicator</b>", styles["Cell"]), Paragraph("<b>Observed value</b>", styles["Cell"])]]
    data += [[Paragraph(escape(str(key.replace("_", " ").title())), styles["Cell"]), Paragraph(escape(str(value)), styles["Cell"])] for key, value in summary.items()]
    if len(data) > 1:
        table = Table(data, colWidths=[55*mm, 115*mm], repeatRows=1)
        table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#e8eef3")),("GRID",(0,0),(-1,-1),0.35,colors.HexColor("#dce3e9")),("VALIGN",(0,0),(-1,-1),"TOP"),("LEFTPADDING",(0,0),(-1,-1),6),("RIGHTPADDING",(0,0),(-1,-1),6),("TOPPADDING",(0,0),(-1,-1),5),("BOTTOMPADDING",(0,0),(-1,-1),5)]))
        story += [Paragraph("Executive summary", styles["Section"]), table]
    story.append(Paragraph("Verdict rationale", styles["Section"]))
    for reason in scan.get("verdict_reasons", []):
        story.append(Paragraph("• " + escape(str(reason)), styles["BodyText"]))
    profiles = scan.get("readiness_profiles") if isinstance(scan.get("readiness_profiles"), dict) else {}
    profile_items = profiles.get("profiles") if isinstance(profiles.get("profiles"), dict) else {}
    if profile_items:
        story.append(Paragraph("Readiness profiles", styles["Section"]))
        for name, item in profile_items.items():
            if isinstance(item, dict):
                story.append(Paragraph(f"<b>{escape(name.replace('_', ' ').title())}: {escape(str(item.get('status', 'unknown')))}</b>", styles["BodyText"]))
                story.append(Paragraph(escape(str(item.get("description", ""))), styles["Small"]))
    dimensions = profiles.get("dimensions") if isinstance(profiles.get("dimensions"), dict) else {}
    if dimensions:
        story.append(Paragraph("Readiness dimensions", styles["Section"]))
        for name, item in dimensions.items():
            if isinstance(item, dict):
                story.append(Paragraph(f"<b>{escape(name.replace('_', ' ').title())}: {escape(str(item.get('status', 'unknown')))}</b>", styles["BodyText"]))
                for evidence in item.get("evidence", []):
                    story.append(Paragraph("• " + escape(str(evidence)), styles["Small"]))
    story.append(Paragraph("Findings", styles["Section"]))
    for finding in scan.get("findings", []):
        if isinstance(finding, dict):
            story.append(Paragraph(f"<b>{escape(str(finding.get('severity', 'info')).upper())} — {escape(str(finding.get('title', finding.get('id', 'Finding'))))}</b>", styles["BodyText"]))
            if finding.get("description"):
                story.append(Paragraph(escape(str(finding["description"])), styles["Small"]))
    if include_full_evidence:
        story += [PageBreak(), Paragraph("Full technical evidence", styles["Section"])]
        raw = json.dumps(scan, ensure_ascii=False, indent=2, sort_keys=True, default=str)
        story.append(Preformatted(raw[:120000], ParagraphStyle("JSON", fontName="Courier", fontSize=5.8, leading=7, wordWrap="CJK")))
    story += [Spacer(1, 5*mm), Paragraph("Limitations", styles["Section"]),
              Paragraph("Point-in-time external assessment, not a PKI certification. Internal CA governance, HSM controls and crypto agility are not remotely verifiable. Failed probes are inconclusive. Client-submitted scan data is not cryptographically attested by this export service.", styles["Small"]),
              Paragraph(f"Evidence SHA-256: {digest}", styles["Small"])]
    def draw_page(canvas, document):
        canvas.saveState()
        width, height = A4
        canvas.setStrokeColor(colors.HexColor("#dce3e9"))
        canvas.setLineWidth(0.5)
        canvas.line(17*mm, 12*mm, width-17*mm, 12*mm)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(muted)
        canvas.drawString(17*mm, 8*mm, "I’mPQCready  ·  PQC Readiness Assessment")
        canvas.drawRightString(width-17*mm, 8*mm, f"Page {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=draw_page, onLaterPages=draw_page)
    return buffer.getvalue()


@router.post("/api/public/pqc-readiness/report/{format}")
async def export_pqc_report(format: str, payload: ReportRequest, request: Request):
    client_ip = request.client.host if request.client else 'unknown'
    await enforce_report_rate_limit(client_ip)
    if format not in ("html", "pdf"):
        raise HTTPException(status_code=404, detail="Formato report non supportato.")
    scan = payload.scan_result
    _, digest = _canonical(scan)
    host, _, _ = _validate(scan)
    generated = datetime.now(timezone.utc).isoformat()
    if format == "html":
        content = _html_document(scan, digest, generated, payload.include_full_evidence).encode("utf-8")
        media_type = "text/html; charset=utf-8"
    else:
        content = _pdf_document(scan, digest, generated, payload.include_full_evidence)
        media_type = "application/pdf"
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="pqc-readiness-{host}.{format}"', "X-Report-SHA256": digest},
    )
