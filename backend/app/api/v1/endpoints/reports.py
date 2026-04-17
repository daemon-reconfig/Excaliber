"""
Reports & Export endpoint
Generates PDF reports via ReportLab and STIX 2.1 / CSV IoC exports.
"""
import io
import csv
import json
import uuid
from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse, JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.core.database import get_db
from app.core.security import get_current_user
from app.models.user import User
from app.models.ioc import IoC, Severity
from app.models.sample import Sample, AnalysisReport, AnalysisStatus, Verdict
from app.models.campaign import Campaign
from app.models.alert import Alert

router = APIRouter(prefix="/reports", tags=["Reports"])

# ---------------------------------------------------------------------------
# ReportLab helpers (no system library deps required)
# ---------------------------------------------------------------------------
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak,
    HRFlowable, KeepTogether,
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT

_BLUE   = colors.HexColor("#1a56db")
_DARK   = colors.HexColor("#1e3a5f")
_GRAY   = colors.HexColor("#6b7280")
_RED    = colors.HexColor("#b91c1c")
_ORANGE = colors.HexColor("#c2410c")
_GREEN  = colors.HexColor("#15803d")
_YELLOW = colors.HexColor("#a16207")
_BGBLUE = colors.HexColor("#eff6ff")
_BGRED  = colors.HexColor("#fee2e2")
_BGORANGE = colors.HexColor("#ffedd5")
_BGGREEN  = colors.HexColor("#dcfce7")
_WHITE  = colors.white
_STRIP  = colors.HexColor("#f8fafc")


def _mk_styles():
    ss = getSampleStyleSheet()
    n  = ss["Normal"]
    return {
        "title": ParagraphStyle("title", parent=n, fontSize=20, textColor=_BLUE, fontName="Helvetica-Bold", spaceAfter=2),
        "h2":    ParagraphStyle("h2",    parent=n, fontSize=13, textColor=_DARK, fontName="Helvetica-Bold", spaceBefore=10, spaceAfter=4),
        "h3":    ParagraphStyle("h3",    parent=n, fontSize=10, textColor=_DARK, fontName="Helvetica-Bold", spaceBefore=6,  spaceAfter=3),
        "body":  ParagraphStyle("body",  parent=n, fontSize=9,  spaceAfter=4),
        "meta":  ParagraphStyle("meta",  parent=n, fontSize=8,  textColor=_GRAY, spaceAfter=6),
        "mono":  ParagraphStyle("mono",  parent=n, fontSize=7.5, fontName="Courier", spaceAfter=2),
        "footer":ParagraphStyle("footer",parent=n, fontSize=7,  textColor=_GRAY, alignment=TA_CENTER),
        "bullet":ParagraphStyle("bullet",parent=n, fontSize=9,  leftIndent=12,   spaceAfter=2, bulletText="•"),
    }


_PW = A4[0] - 36*mm   # usable page width


def _tbl(headers, rows, col_widths=None):
    data = [headers] + (rows if rows else [["—"] * len(headers)])
    t = Table(data, colWidths=col_widths, repeatRows=1, hAlign="LEFT")
    t.setStyle(TableStyle([
        ("BACKGROUND",   (0, 0), (-1, 0), _BLUE),
        ("TEXTCOLOR",    (0, 0), (-1, 0), _WHITE),
        ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS",(0,1),(-1,-1), [_WHITE, _STRIP]),
        ("GRID",         (0, 0), (-1, -1), 0.25, colors.HexColor("#e2e8f0")),
        ("VALIGN",       (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING",  (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING",   (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 4),
    ]))
    return t


def _kv_tbl(pairs, w1=60*mm):
    w2 = _PW - w1
    t = Table(pairs, colWidths=[w1, w2], hAlign="LEFT")
    t.setStyle(TableStyle([
        ("FONTNAME",     (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS",(0,0),(-1,-1), [_BGBLUE, _WHITE]),
        ("GRID",         (0, 0), (-1, -1), 0.25, colors.HexColor("#e2e8f0")),
        ("VALIGN",       (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING",  (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING",   (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 4),
    ]))
    return t


def _stat_row(stats):
    """stats = list of (label, value, color) tuples."""
    n = len(stats)
    w = _PW / n
    inner = []
    for label, val, col in stats:
        cell = Paragraph(f'<font size="18" color="{col}">{val}</font><br/><font size="7" color="#6b7280">{label}</font>', _mk_styles()["body"])
        inner.append(cell)
    t = Table([inner], colWidths=[w] * n, hAlign="LEFT")
    t.setStyle(TableStyle([
        ("ALIGN",    (0,0),(-1,-1), "CENTER"),
        ("VALIGN",   (0,0),(-1,-1), "MIDDLE"),
        ("BOX",      (0,0),(-1,-1), 0.5, colors.HexColor("#c7d7fc")),
        ("INNERGRID",(0,0),(-1,-1), 0.5, colors.HexColor("#c7d7fc")),
        ("BACKGROUND",(0,0),(-1,-1), _BGBLUE),
        ("TOPPADDING",(0,0),(-1,-1), 8),
        ("BOTTOMPADDING",(0,0),(-1,-1), 8),
    ]))
    return t


def _build_pdf(title: str, sections):
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
        leftMargin=18*mm, rightMargin=18*mm, topMargin=18*mm, bottomMargin=18*mm)
    st = _mk_styles()
    story = []
    story.append(Paragraph("ITIMAP Threat Intelligence Platform", st["meta"]))
    story.append(Paragraph(title, st["title"]))
    story.append(HRFlowable(width="100%", thickness=2, color=_BLUE, spaceAfter=3))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story.append(Paragraph(f"Generated: {now}  |  ITIMAP v1.0  |  CONFIDENTIAL", st["meta"]))
    story.append(Spacer(1, 4*mm))
    for sec in sections:
        sec(story, st)
    story.append(Spacer(1, 8*mm))
    story.append(HRFlowable(width="100%", thickness=0.5, color=_GRAY))
    story.append(Paragraph("ITIMAP Threat Intelligence Platform — Confidential — Do not distribute without authorization", st["footer"]))
    doc.build(story)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Executive Summary Report
# ---------------------------------------------------------------------------

@router.get("/executive")
async def generate_executive_report(
    days: int = Query(30, ge=1, le=365),
    fmt: str = Query("pdf", regex="^(pdf|json)$"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    since = datetime.now(timezone.utc) - timedelta(days=days)

    total_iocs = (await db.execute(select(func.count(IoC.id)))).scalar()
    new_iocs = (await db.execute(
        select(func.count(IoC.id)).where(IoC.created_at >= since)
    )).scalar()
    iocs_by_sev = (await db.execute(
        select(IoC.severity, func.count(IoC.id)).group_by(IoC.severity)
    )).all()
    sev_map = {row[0].value: row[1] for row in iocs_by_sev}

    total_samples = (await db.execute(select(func.count(Sample.id)))).scalar()
    malicious_samples = (await db.execute(
        select(func.count(Sample.id)).where(Sample.verdict == Verdict.MALICIOUS)
    )).scalar()
    suspicious_samples = (await db.execute(
        select(func.count(Sample.id)).where(Sample.verdict == Verdict.SUSPICIOUS)
    )).scalar()

    total_alerts = (await db.execute(select(func.count(Alert.id)))).scalar()
    open_alerts = (await db.execute(
        select(func.count(Alert.id)).where(Alert.status == "new")
    )).scalar()
    critical_alerts = (await db.execute(
        select(func.count(Alert.id)).where(Alert.severity == "critical")
    )).scalar()

    active_campaigns = (await db.execute(
        select(func.count(Campaign.id)).where(Campaign.status == "active")
    )).scalar()

    top_iocs = (await db.execute(
        select(IoC).where(IoC.severity.in_([Severity.CRITICAL, Severity.HIGH]))
        .order_by(IoC.created_at.desc()).limit(25)
    )).scalars().all()

    campaigns = (await db.execute(
        select(Campaign).order_by(Campaign.created_at.desc()).limit(10)
    )).scalars().all()

    alerts = (await db.execute(
        select(Alert).where(Alert.severity == "critical")
        .order_by(Alert.created_at.desc()).limit(15)
    )).scalars().all()

    if fmt == "json":
        return JSONResponse({
            "report_type": "executive_summary",
            "period_days": days,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total_iocs": total_iocs, "new_iocs_in_period": new_iocs,
                "total_samples": total_samples, "malicious_samples": malicious_samples,
                "total_alerts": total_alerts, "open_alerts": open_alerts,
                "critical_alerts": critical_alerts, "active_campaigns": active_campaigns,
            },
            "iocs_by_severity": sev_map,
        })

    def _exec_sections(story, st):
        story.append(Paragraph(f"Executive Summary — Last {days} Days", st["h2"]))
        story.append(_stat_row([
            ("Total IoCs",        f"{total_iocs:,}",   "#1a56db"),
            (f"New (Last {days}d)", f"{new_iocs:,}",    "#1a56db"),
            ("Total Alerts",      f"{total_alerts:,}", "#1a56db"),
            ("Active Campaigns",  str(active_campaigns),"#1a56db"),
        ]))
        story.append(Spacer(1, 3*mm))
        story.append(_stat_row([
            ("Critical IoCs",     str(sev_map.get('critical',0)), "#b91c1c"),
            ("High IoCs",         str(sev_map.get('high',0)),     "#c2410c"),
            ("Malicious Samples", str(malicious_samples),          "#b91c1c"),
            ("Critical Alerts",   str(critical_alerts),            "#b91c1c"),
        ]))
        story.append(Spacer(1, 5*mm))

        story.append(Paragraph("Threat Landscape Overview", st["h2"]))
        story.append(Paragraph(
            f"During this reporting period, ITIMAP ingested and correlated intelligence from 5 active "
            f"threat feeds (URLhaus, ThreatFox, MalwareBazaar, OpenPhish, Feodo Tracker). A total of "
            f"<b>{new_iocs:,}</b> new indicators were processed, with <b>{sev_map.get('critical',0)} critical</b> "
            f"and <b>{sev_map.get('high',0)} high</b> severity IoCs identified. The correlation engine "
            f"generated <b>{critical_alerts} critical alerts</b> requiring immediate attention. "
            f"{malicious_samples + suspicious_samples} malware samples showed malicious or suspicious behavior.",
            st["body"]
        ))

        story.append(Paragraph("Top Critical / High Severity IoCs", st["h2"]))
        ioc_rows = [
            [i.value[:55] + ("…" if len(i.value) > 55 else ""),
             i.type.value,
             i.severity.value.upper(),
             ", ".join((i.sources or [])[:3]),
             i.created_at.strftime("%Y-%m-%d") if i.created_at else "—"]
            for i in top_iocs
        ]
        story.append(_tbl(
            ["Indicator", "Type", "Severity", "Sources", "First Seen"],
            ioc_rows,
            col_widths=[80*mm, 20*mm, 20*mm, 35*mm, 22*mm],
        ))

        story.append(PageBreak())
        story.append(Paragraph("Active Campaigns", st["h2"]))
        camp_rows = [
            [c.name[:40], c.threat_actor or "—", c.status, f"{c.confidence}%",
             ", ".join((c.target_sectors or [])[:3]) or "—"]
            for c in campaigns
        ]
        story.append(_tbl(
            ["Campaign", "Threat Actor", "Status", "Conf.", "Target Sectors"],
            camp_rows,
            col_widths=[55*mm, 35*mm, 22*mm, 15*mm, 50*mm],
        ))

        story.append(Paragraph("Critical Alerts", st["h2"]))
        alert_rows = [
            [a.title[:65] + ("…" if len(a.title) > 65 else ""),
             a.severity.upper(),
             a.status,
             a.created_at.strftime("%Y-%m-%d %H:%M") if a.created_at else "—"]
            for a in alerts
        ]
        story.append(_tbl(
            ["Alert", "Severity", "Status", "Timestamp"],
            alert_rows,
            col_widths=[90*mm, 20*mm, 25*mm, 42*mm],
        ))

        story.append(Paragraph("Key Findings & Recommendations", st["h2"]))
        recs = [
            f"Immediate investigation recommended for all <b>critical severity IoCs</b> — block at perimeter firewall and proxy.",
            f"<b>{malicious_samples + suspicious_samples} malware samples</b> analyzed; review endpoint telemetry for matching SHA256 hashes.",
            f"Threat feed correlation revealed <b>{critical_alerts} critical cross-source matches</b> indicating active threat actor infrastructure.",
            "Review and update YARA rules to increase detection coverage of packed and obfuscated samples.",
            "Share confirmed IoCs with sector peers via STIX 2.1 bundle export (Reports → IoC Export).",
            f"<b>{open_alerts}</b> alerts remain open and require analyst triage.",
        ]
        for r in recs:
            story.append(Paragraph(f"• {r}", st["body"]))

    pdf_bytes = _build_pdf(f"Executive Threat Intelligence Summary ({days} Days)", [_exec_sections])
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=executive-summary-{days}d.pdf"},
    )


# ---------------------------------------------------------------------------
# Campaign Report
# ---------------------------------------------------------------------------

@router.get("/campaign/{campaign_id}")
async def generate_campaign_report(
    campaign_id: int,
    fmt: str = Query("pdf", regex="^(pdf|json)$"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(Campaign).where(Campaign.id == campaign_id))
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")

    iocs = (await db.execute(
        select(IoC).where(IoC.campaigns.any(Campaign.id == campaign_id))
        .order_by(IoC.severity.desc()).limit(200)
    )).scalars().all()

    if fmt == "json":
        return JSONResponse({
            "report_type": "campaign",
            "campaign": {
                "id": campaign.id, "name": campaign.name,
                "threat_actor": campaign.threat_actor,
                "status": campaign.status, "confidence": campaign.confidence,
                "target_sectors": campaign.target_sectors,
            },
            "ioc_count": len(iocs),
            "iocs": [{"value": i.value, "type": i.type.value, "severity": i.severity.value} for i in iocs[:50]],
        })

    def _camp_sections(story, st):
        story.append(Paragraph("Campaign Overview", st["h2"]))
        story.append(_kv_tbl([
            ["Campaign Name",    campaign.name],
            ["Threat Actor",     campaign.threat_actor or "—"],
            ["Status",           campaign.status],
            ["Confidence",       f"{campaign.confidence}%"],
            ["Target Sectors",   ", ".join(campaign.target_sectors or []) or "—"],
            ["Target Countries", ", ".join(campaign.target_countries or []) or "—"],
            ["Tags",             ", ".join(campaign.tags or []) or "—"],
            ["Description",      campaign.description or "—"],
        ]))
        story.append(Spacer(1, 4*mm))
        story.append(Paragraph(f"Associated IoCs ({len(iocs)} total)", st["h2"]))
        ioc_rows = [
            [i.value[:65] + ("…" if len(i.value) > 65 else ""),
             i.type.value,
             i.severity.value.upper(),
             ", ".join((i.sources or [])[:3])]
            for i in iocs[:100]
        ]
        story.append(_tbl(
            ["Indicator", "Type", "Severity", "Sources"],
            ioc_rows,
            col_widths=[95*mm, 25*mm, 25*mm, 32*mm],
        ))

    pdf_bytes = _build_pdf(f"Campaign Report: {campaign.name}", [_camp_sections])
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=campaign-{campaign_id}.pdf"},
    )


# ---------------------------------------------------------------------------
# Sample Analysis PDF Report
# ---------------------------------------------------------------------------

@router.get("/sample/{sample_id}")
async def generate_sample_report(
    sample_id: int,
    fmt: str = Query("pdf", regex="^(pdf|json)$"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(Sample).where(Sample.id == sample_id))
    sample = result.scalar_one_or_none()
    if not sample:
        raise HTTPException(status_code=404, detail="Sample not found")

    if sample.analysis_status not in (
        AnalysisStatus.COMPLETED, AnalysisStatus.STATIC_COMPLETE, AnalysisStatus.DYNAMIC_COMPLETE
    ):
        raise HTTPException(status_code=422, detail="Analysis not yet complete")

    report_res = await db.execute(
        select(AnalysisReport).where(AnalysisReport.sample_id == sample_id)
        .order_by(AnalysisReport.generated_at.desc())
    )
    report = report_res.scalar_one_or_none()
    rc = report.content if report else {}

    if fmt == "json":
        return JSONResponse({
            "report_type": "sample_analysis",
            "sample_id": sample_id,
            "filename": sample.filename,
            "sha256": sample.sha256,
            "verdict": sample.verdict.value if sample.verdict else "unknown",
            "threat_score": sample.threat_score,
            "analysis_content": rc,
            "summary": report.summary if report else "",
        })

    static  = rc.get("static", {})
    dynamic = rc.get("dynamic", {})
    yara    = rc.get("yara", [])
    pe      = static.get("pe_info", {})
    strings_info = static.get("strings", {})
    net     = dynamic.get("network", {})
    procs   = dynamic.get("processes", {})
    reg     = dynamic.get("registry", {})
    files   = dynamic.get("files", {})
    sigs    = dynamic.get("signatures", [])
    susp    = static.get("suspicious_indicators", [])

    def _sample_sections(story, st):
        # File overview
        story.append(Paragraph("File Overview", st["h2"]))
        verdict_str = sample.verdict.value.upper() if sample.verdict else "UNKNOWN"
        score = sample.threat_score or 0.0
        story.append(_kv_tbl([
            ["Filename",     sample.filename or "—"],
            ["SHA256",       sample.sha256],
            ["SHA1",         sample.sha1 or "—"],
            ["MD5",          sample.md5 or "—"],
            ["File Type",    sample.file_type or static.get("file_type", "—")],
            ["File Size",    f"{(sample.file_size or 0)/1024:.1f} KB"],
            ["Entropy",      f"{static.get('entropy', 0):.4f}"],
            ["Verdict",      verdict_str],
            ["Threat Score", f"{score:.0f} / 100"],
            ["YARA Matches", ", ".join(yara) if yara else "None"],
            ["Analysis Completed",
             sample.analysis_completed_at.strftime("%Y-%m-%d %H:%M UTC")
             if sample.analysis_completed_at else "—"],
        ]))
        story.append(Spacer(1, 3*mm))

        # Behavioral signatures
        if sigs:
            story.append(Paragraph("Behavioral Signatures Detected", st["h2"]))
            for s in sigs:
                story.append(Paragraph(f"• {s}", st["body"]))
            story.append(Spacer(1, 2*mm))

        # PE info
        story.append(Paragraph("Static Analysis — PE Information", st["h2"]))
        story.append(_kv_tbl([
            ["Machine",          pe.get("machine", "—")],
            ["64-bit",           "Yes" if pe.get("is_64bit") else "No"],
            ["Subsystem",        pe.get("subsystem", "—")],
            ["Sections",         str(pe.get("num_sections", "—"))],
            ["Compile Timestamp",pe.get("compile_timestamp", "—")],
            ["Possibly Packed",  "⚠ YES" if pe.get("possibly_packed") else "No"],
        ]))

        # PE sections
        sections_list = pe.get("sections", [])
        if sections_list:
            story.append(Spacer(1, 3*mm))
            sec_rows = [[s.get("name",""),str(s.get("virtual_size","")),
                         str(s.get("raw_size","")),f"{s.get('entropy',0):.2f}"]
                        for s in sections_list]
            story.append(_tbl(
                ["Section Name","Virtual Size","Raw Size","Entropy"],
                sec_rows,
                col_widths=[50*mm,40*mm,40*mm,47*mm],
            ))

        # Strings summary
        story.append(Spacer(1, 3*mm))
        story.append(Paragraph("Extracted Strings Summary", st["h3"]))
        story.append(_kv_tbl([
            ["Total strings",    str(strings_info.get("total_count", 0))],
            ["URLs",             str(len(strings_info.get("urls", [])))],
            ["IP Addresses",     str(len(strings_info.get("ips", [])))],
            ["File Paths",       str(len(strings_info.get("file_paths", [])))],
            ["Registry Keys",    str(len(strings_info.get("registry_keys", [])))],
            ["Interesting Strs", str(len(strings_info.get("interesting", [])))],
        ]))

        # Suspicious indicators
        if susp:
            story.append(Spacer(1, 3*mm))
            story.append(Paragraph("Suspicious Indicators", st["h3"]))
            susp_rows = [[s["indicator"], s.get("context","")[:80]] for s in susp]
            story.append(_tbl(
                ["Indicator", "Context"],
                susp_rows,
                col_widths=[45*mm, 132*mm],
            ))

        # Dynamic analysis
        story.append(PageBreak())
        story.append(Paragraph("Dynamic Analysis (Sandbox Execution)", st["h2"]))
        exec_time = dynamic.get("execution_time", 0)
        mutexes   = ", ".join(dynamic.get("mutexes", []) or ["—"])
        story.append(Paragraph(f"Execution time: {exec_time}s  |  Mutexes: {mutexes}", st["body"]))

        # Network
        story.append(Paragraph("Network Activity", st["h3"]))
        dns = net.get("dns_queries", [])
        if dns:
            story.append(Paragraph(f"DNS Queries: {', '.join(dns)}", st["body"]))
        http_reqs = net.get("http_requests", [])
        if http_reqs:
            http_rows = [[r.get("method","GET"), r.get("url","")[:70], str(r.get("response_code",""))] for r in http_reqs]
            story.append(_tbl(["Method","URL","Status"], http_rows, col_widths=[18*mm,130*mm,29*mm]))
        tcp = net.get("tcp_connections", [])
        if tcp:
            tcp_rows = [[c.get("ip",""), str(c.get("port","")), c.get("protocol","")] for c in tcp]
            story.append(_tbl(["IP","Port","Protocol"], tcp_rows, col_widths=[60*mm,40*mm,77*mm]))
        if not dns and not http_reqs and not tcp:
            story.append(Paragraph("No network activity observed.", st["body"]))

        # Processes
        story.append(Paragraph("Process Activity", st["h3"]))
        created_procs = procs.get("created", [])
        if created_procs:
            proc_rows = [[p.get("name",""), str(p.get("pid","")), p.get("cmdline","")[:80]] for p in created_procs]
            story.append(_tbl(["Name","PID","Command Line"], proc_rows, col_widths=[35*mm,20*mm,122*mm]))
        injected = procs.get("injected", [])
        if injected:
            inj_rows = [[p.get("target",""), str(p.get("target_pid","")), p.get("technique","")] for p in injected]
            story.append(Paragraph("⚠ Process Injection Detected:", st["h3"]))
            story.append(_tbl(["Target Process","PID","Technique"], inj_rows, col_widths=[60*mm,30*mm,87*mm]))
        if not created_procs and not injected:
            story.append(Paragraph("No significant process activity observed.", st["body"]))

        # File system
        story.append(Paragraph("File System Activity", st["h3"]))
        all_files = []
        for act, lst in [("Created", files.get("created",[])), ("Modified", files.get("modified",[])), ("Deleted", files.get("deleted",[]))]:
            for f in lst:
                all_files.append([act, f])
        if all_files:
            story.append(_tbl(["Action","Path"], all_files, col_widths=[22*mm,155*mm]))
        else:
            story.append(Paragraph("No significant file system activity observed.", st["body"]))

        # Registry
        story.append(Paragraph("Registry Activity", st["h3"]))
        all_reg = []
        for act, lst in [("Created", reg.get("created",[])), ("Modified", reg.get("modified",[])), ("Deleted", reg.get("deleted",[]))]:
            for r in lst:
                all_reg.append([act, r[:100]])
        if all_reg:
            story.append(_tbl(["Action","Key/Value"], all_reg, col_widths=[22*mm,155*mm]))
        else:
            story.append(Paragraph("No significant registry activity observed.", st["body"]))

        # Services / scheduled tasks
        svc = dynamic.get("services_created", [])
        tasks = dynamic.get("scheduled_tasks", [])
        if svc or tasks:
            story.append(Paragraph("Persistence", st["h3"]))
            if svc:
                story.append(Paragraph(f"Services created: {', '.join(svc)}", st["body"]))
            if tasks:
                story.append(Paragraph(f"Scheduled tasks: {', '.join(tasks)}", st["body"]))

    pdf_bytes = _build_pdf(
        f"Malware Analysis Report: {sample.filename or sample.sha256[:16]}",
        [_sample_sections]
    )
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=sample-analysis-{sample_id}.pdf"},
    )


# ---------------------------------------------------------------------------
# IoC Export — STIX 2.1, CSV, JSON
# ---------------------------------------------------------------------------

@router.get("/iocs/export")
async def export_iocs(
    fmt: str = Query("stix", regex="^(stix|csv|json)$"),
    severity: str | None = Query(None),
    hours: int | None = Query(None, ge=1),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = select(IoC)
    if severity:
        try:
            sev_enum = Severity(severity.lower())
            query = query.where(IoC.severity == sev_enum)
        except ValueError:
            pass
    if hours:
        since = datetime.now(timezone.utc) - timedelta(hours=hours)
        query = query.where(IoC.created_at >= since)

    query = query.order_by(IoC.created_at.desc()).limit(5000)
    iocs = (await db.execute(query)).scalars().all()

    if fmt == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["id","type","value","severity","confidence","sources","tags","created_at"])
        for i in iocs:
            writer.writerow([
                i.id, i.type.value, i.value, i.severity.value, i.confidence,
                "|".join(i.sources or []), "|".join(i.tags or []),
                i.created_at.isoformat() if i.created_at else "",
            ])
        output.seek(0)
        return StreamingResponse(
            io.BytesIO(output.getvalue().encode()),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=itimap-iocs.csv"},
        )

    if fmt == "json":
        return JSONResponse([{
            "id": i.id, "type": i.type.value, "value": i.value,
            "severity": i.severity.value, "confidence": i.confidence,
            "sources": i.sources or [], "tags": i.tags or [],
            "created_at": i.created_at.isoformat() if i.created_at else None,
        } for i in iocs])

    # STIX 2.1 bundle
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    identity_id = "identity--itimap-threat-intelligence-platform"

    stix_type_map = {
        "ipv4": "ipv4-addr", "ipv6": "ipv6-addr",
        "domain": "domain-name", "url": "url",
        "md5": "file", "sha1": "file", "sha256": "file",
        "email": "email-addr",
    }

    objects: list[dict] = [{
        "type": "identity", "spec_version": "2.1",
        "id": identity_id,
        "name": "ITIMAP", "identity_class": "system",
        "description": "ITIMAP Threat Intelligence Platform",
        "created": now_str, "modified": now_str,
    }]

    for ioc in iocs:
        stix_t = stix_type_map.get(ioc.type.value)
        if not stix_t:
            continue

        obj_id = f"{stix_t}--{uuid.uuid5(uuid.NAMESPACE_DNS, ioc.value)}"

        observable: dict = {"type": stix_t, "spec_version": "2.1", "id": obj_id}
        if stix_t == "file":
            hf = {"md5":"MD5","sha1":"SHA-1","sha256":"SHA-256"}.get(ioc.type.value,"MD5")
            observable["hashes"] = {hf: ioc.value}
        else:
            observable["value"] = ioc.value
        objects.append(observable)

        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, 'ind-'+ioc.value)}"
        pv = ioc.value.replace("'", "\\'")
        if stix_t == "file":
            hf2 = {"md5":"MD5","sha1":"SHA-1","sha256":"SHA-256"}.get(ioc.type.value,"MD5")
            pattern = f"[file:hashes.'{hf2}' = '{pv}']"
        elif stix_t in ("ipv4-addr","ipv6-addr"):
            pattern = f"[{stix_t}:value = '{pv}']"
        elif stix_t == "domain-name":
            pattern = f"[domain-name:value = '{pv}']"
        elif stix_t == "url":
            pattern = f"[url:value = '{pv}']"
        elif stix_t == "email-addr":
            pattern = f"[email-addr:value = '{pv}']"
        else:
            pattern = f"[{stix_t}:value = '{pv}']"

        ts = ioc.created_at.strftime("%Y-%m-%dT%H:%M:%SZ") if ioc.created_at else now_str
        objects.append({
            "type": "indicator", "spec_version": "2.1", "id": ind_id,
            "created": ts, "modified": ts,
            "name": f"{ioc.type.value}: {ioc.value[:80]}",
            "description": ioc.description or f"IoC from ITIMAP — {', '.join(ioc.sources or [])}",
            "pattern": pattern, "pattern_type": "stix",
            "indicator_types": ["malicious-activity"],
            "valid_from": ts,
            "confidence": int(ioc.confidence),
            "labels": ioc.tags or [],
            "created_by_ref": identity_id,
        })

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "spec_version": "2.1",
        "objects": objects,
    }
    bundle_bytes = json.dumps(bundle, indent=2).encode()
    return StreamingResponse(
        io.BytesIO(bundle_bytes),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=itimap-stix21.json"},
    )


# ---------------------------------------------------------------------------
# List campaigns for the report form dropdown
# ---------------------------------------------------------------------------

@router.get("/campaigns/list")
async def list_campaigns_for_report(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = (await db.execute(
        select(Campaign.id, Campaign.name, Campaign.threat_actor, Campaign.status)
        .order_by(Campaign.name)
    )).all()
    return [{"id": r[0], "name": r[1], "threat_actor": r[2], "status": r[3]} for r in rows]
