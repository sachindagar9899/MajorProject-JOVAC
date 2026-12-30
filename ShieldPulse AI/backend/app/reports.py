import csv
import io
from datetime import datetime, timezone
from typing import Dict, Any
from sqlalchemy.orm import Session
from .models import Asset, Vulnerability, SecurityEvent, ThreatAlert, Incident, AnomalyRecord
from .risk_engine import recalculate_all_risks, get_remediation_priorities


def build_report_summary(db: Session) -> Dict[str, Any]:
    risk = recalculate_all_risks(db, record_snapshot=False)
    assets = db.query(Asset).all()
    vulns = db.query(Vulnerability).all()
    events = db.query(SecurityEvent).all()
    threats = db.query(ThreatAlert).all()
    incidents = db.query(Incident).all()
    anomalies = db.query(AnomalyRecord).all()
    priorities = get_remediation_priorities(db, limit=10)

    vuln_by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    vuln_by_status = {"open": 0, "in_progress": 0, "mitigated": 0, "accepted": 0}
    for v in vulns:
        sev = v.severity.lower()
        if sev in vuln_by_sev and v.status in ("open", "in_progress"):
            vuln_by_sev[sev] += 1
        st = v.status.lower()
        if st in vuln_by_status:
            vuln_by_status[st] += 1

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "organization_posture": risk,
        "inventory_summary": {
            "total_assets": len(assets),
            "online_assets": sum(1 for a in assets if a.status == "online"),
            "critical_assets": sum(1 for a in assets if a.criticality == "critical"),
        },
        "vulnerability_summary": {
            "total": len(vulns),
            "open_by_severity": vuln_by_sev,
            "by_status": vuln_by_status,
        },
        "monitoring_summary": {
            "total_events": len(events),
            "unacknowledged_alerts": sum(1 for e in events if not e.acknowledged),
            "correlated_threats": len(threats),
            "ml_anomalies": len(anomalies),
            "open_incidents": sum(1 for i in incidents if i.status not in ("Resolved", "Closed")),
        },
        "top_remediation_priorities": priorities,
        "assets": [
            {
                "id": a.id,
                "name": a.name,
                "hostname": a.hostname,
                "ip_address": a.ip_address,
                "asset_type": a.asset_type,
                "criticality": a.criticality,
                "status": a.status,
                "risk_score": a.risk_score,
                "risk_factors": a.risk_factors,
            }
            for a in sorted(assets, key=lambda x: x.risk_score, reverse=True)
        ],
    }


def export_vulnerabilities_csv(db: Session) -> str:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "CVE", "Title", "Severity", "CVSS", "Status", "Asset", "Remediation Steps", "Source"])

    assets_map = {a.id: a.name for a in db.query(Asset).all()}
    for v in db.query(Vulnerability).all():
        writer.writerow([
            v.id,
            v.cve_id,
            v.title,
            v.severity,
            v.cvss_score,
            v.status,
            assets_map.get(v.asset_id, "Unknown"),
            v.remediation_steps,
            v.source or "manual",
        ])
    return output.getvalue()


def generate_pdf_report(db: Session) -> bytes:
    """Generate a clean, professional PDF Executive Report using ReportLab."""
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors

    summary_data = build_report_summary(db)
    p = summary_data["organization_posture"]
    inv = summary_data["inventory_summary"]
    vuln = summary_data["vulnerability_summary"]
    mon = summary_data["monitoring_summary"]

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "TitleStyle",
        parent=styles["Heading1"],
        fontSize=20,
        textColor=colors.HexColor("#0284c7"),
        spaceAfter=10,
    )
    sub_style = ParagraphStyle(
        "SubStyle",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#64748b"),
        spaceAfter=15,
    )

    story = [
        Paragraph("ShieldPulse AI — Executive Cybersecurity Posture Report", title_style),
        Paragraph(f"Generated: {datetime.now(timezone.utc).strftime('%B %d, %Y %H:%M UTC')} | Classification: Internal / Confidential", sub_style),
        Spacer(1, 10),
    ]

    # Executive KPI Summary Table
    kpi_table_data = [
        ["Metric", "Value", "Risk Status"],
        ["Overall Risk Score", f"{p['overall_score']} / 100", f"Level: {p['risk_level']} (Grade {p['posture_grade']})"],
        ["Monitored Assets", f"{inv['total_assets']} ({inv['critical_assets']} Critical)", f"{inv['online_assets']} Online"],
        ["Open Vulnerabilities", f"{vuln['total']} total", f"{vuln['open_by_severity']['critical']} Critical / {vuln['open_by_severity']['high']} High"],
        ["Correlated Threat Alerts", f"{mon['correlated_threats']}", "Automated Rule Triggers"],
        ["ML Anomalies Detected", f"{mon['ml_anomalies']}", "Isolation Forest Baseline"],
        ["Open Incidents", f"{mon['open_incidents']}", "Active Investigations"],
    ]

    t = Table(kpi_table_data, colWidths=[200, 150, 190])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
    ]))
    story.append(t)
    story.append(Spacer(1, 15))

    # Prioritized Remediation Roadmap
    story.append(Paragraph("<b>Top Priority Remediation Roadmap</b>", styles["Heading2"]))
    roadmap_data = [["CVE ID", "Target Asset", "Severity", "CVSS", "Action Plan"]]
    for item in summary_data["top_remediation_priorities"][:6]:
        roadmap_data.append([
            item["cve_id"],
            item["asset_name"][:20],
            item["severity"].upper(),
            str(item["cvss_score"]),
            item["remediation_steps"][:45] or "Apply patch",
        ])

    rt = Table(roadmap_data, colWidths=[90, 110, 65, 50, 225])
    rt.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
    ]))
    story.append(rt)

    doc.build(story)
    return buf.getvalue()
