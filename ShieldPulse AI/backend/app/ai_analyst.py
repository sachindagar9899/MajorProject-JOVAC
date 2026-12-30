import os
from typing import Dict, Any, List, Optional
import httpx
from sqlalchemy.orm import Session
from .models import Asset, Vulnerability, SecurityEvent, ThreatAlert, Incident, AnomalyRecord
from .risk_engine import recalculate_all_risks, get_remediation_priorities


def _build_posture_context(db: Session) -> Dict[str, Any]:
    risk = recalculate_all_risks(db, record_snapshot=False)
    assets = db.query(Asset).all()
    vulns = db.query(Vulnerability).all()
    events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(25).all()
    threats = db.query(ThreatAlert).filter(ThreatAlert.status == "active").all()
    incidents = db.query(Incident).all()
    anomalies = db.query(AnomalyRecord).order_by(AnomalyRecord.detected_at.desc()).limit(10).all()
    priorities = get_remediation_priorities(db, limit=5)

    open_vulns = [v for v in vulns if v.status in ("open", "in_progress")]
    unack_events = [e for e in events if not e.acknowledged]

    return {
        "risk": risk,
        "total_assets": len(assets),
        "top_risky_assets": [
            {
                "name": a.name,
                "type": a.asset_type,
                "criticality": a.criticality,
                "risk_score": a.risk_score,
                "open_ports": a.open_ports,
            }
            for a in sorted(assets, key=lambda x: x.risk_score, reverse=True)[:4]
        ],
        "open_vulns_count": len(open_vulns),
        "critical_vulns_count": sum(1 for v in open_vulns if v.severity == "critical"),
        "high_vulns_count": sum(1 for v in open_vulns if v.severity == "high"),
        "unack_events_count": len(unack_events),
        "active_threats_count": len(threats),
        "open_incidents_count": sum(1 for i in incidents if i.status not in ("Resolved", "Closed")),
        "ml_anomalies_count": len(anomalies),
        "recent_events": [
            {
                "type": e.event_type,
                "severity": e.severity,
                "source_ip": e.source_ip,
                "target": e.target,
                "message": e.message,
                "is_simulated": e.is_simulated,
            }
            for e in events[:6]
        ],
        "priorities": priorities,
    }


async def _call_external_llm(system_prompt: str, user_prompt: str) -> Optional[Dict[str, str]]:
    """Optionally call OpenAI or Gemini if configured; otherwise fallback cleanly to local intelligence."""
    openai_key = os.getenv("OPENAI_API_KEY", "").strip()
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()

    if openai_key:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {openai_key}"},
                    json={
                        "model": os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                        "temperature": 0.2,
                    },
                )
                if resp.status_code == 200:
                    data = resp.json()
                    return {
                        "text": data["choices"][0]["message"]["content"],
                        "provider": f"OpenAI ({os.getenv('OPENAI_MODEL', 'gpt-4o-mini')})",
                    }
        except Exception:
            pass

    if gemini_key:
        try:
            model = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={gemini_key}"
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    url,
                    json={
                        "contents": [{"parts": [{"text": f"{system_prompt}\n\n{user_prompt}"}]}],
                        "generationConfig": {"temperature": 0.2},
                    },
                )
                if resp.status_code == 200:
                    data = resp.json()
                    text = data["candidates"][0]["content"]["parts"][0]["text"]
                    return {"text": text, "provider": f"Gemini ({model})"}
        except Exception:
            pass

    return None


async def generate_executive_brief(db: Session) -> Dict[str, Any]:
    ctx = _build_posture_context(db)
    risk = ctx["risk"]
    priorities = ctx["priorities"]

    system_prompt = (
        "You are ShieldPulse AI CISO. Provide an executive threat posture briefing for leadership. "
        "Highlight business risk, active alerts, and immediate actions."
    )
    user_prompt = f"Live Posture Context:\n{ctx}"

    llm_res = await _call_external_llm(system_prompt, user_prompt)
    if llm_res:
        return {
            "summary": llm_res["text"],
            "provider": llm_res["provider"],
            "risk_level": risk["risk_level"],
            "top_actions": [f"Remediate {p['cve_id']} on {p['asset_name']}" for p in priorities[:3]],
        }

    # Zero-dependency local AI intelligence engine
    top_asset = ctx["top_risky_assets"][0] if ctx["top_risky_assets"] else None
    top_vuln = priorities[0] if priorities else None

    summary = (
        f"Organization posture is rated **{risk['risk_level']}** (Score: **{risk['overall_score']}/100**, "
        f"Grade: **{risk['posture_grade']}**) across **{ctx['total_assets']}** monitored assets. "
        f"Identified **{ctx['critical_vulns_count']}** critical and **{ctx['high_vulns_count']}** high-severity open vulnerabilities, "
        f"alongside **{ctx['unack_events_count']}** active alerts and **{ctx['active_threats_count']}** correlated threat rules. "
        f"Asset **{top_asset['name'] if top_asset else 'Production Node'}** carries the highest exposure burden."
    )

    actions = []
    for p in priorities[:3]:
        actions.append(
            f"Remediate {p['cve_id']} ({p['severity'].upper()}, CVSS {p['cvss_score']}) on {p['asset_name']} — ~{p['estimated_risk_reduction']} pts reduction"
        )
    if ctx["unack_events_count"] > 0:
        actions.append(f"Acknowledge and triage {ctx['unack_events_count']} open telemetry alerts")

    return {
        "summary": summary,
        "provider": "ShieldPulse Embedded Rule & Telemetry Engine",
        "risk_level": risk["risk_level"],
        "top_actions": actions[:3],
    }


async def ai_security_chat(db: Session, message: str) -> Dict[str, Any]:
    ctx = _build_posture_context(db)
    risk = ctx["risk"]
    priorities = ctx["priorities"]

    system_prompt = (
        "You are ShieldAI, an enterprise Virtual Security Operations Analyst. "
        "Use the live posture data from the organization's database to answer accurately."
    )
    user_prompt = f"Live Posture Context:\n{ctx}\n\nUser Question: {message}"

    llm_res = await _call_external_llm(system_prompt, user_prompt)
    if llm_res:
        return {
            "reply": llm_res["text"],
            "provider": llm_res["provider"],
            "recommendations": [f"Fix {p['cve_id']} on {p['asset_name']}" for p in priorities[:3]],
            "context_used": {"overall_score": risk["overall_score"], "grade": risk["posture_grade"]},
        }

    q = message.lower()
    recs: List[str] = []

    # Question matching against real database context
    if any(k in q for k in ("first", "priority", "fix", "patch", "remediat")):
        if priorities:
            lines = ["### Prioritized Remediation Roadmap (CVSS + Asset Criticality):"]
            for idx, p in enumerate(priorities[:5], 1):
                lines.append(
                    f"{idx}. **{p['cve_id']}** — *{p['title']}* on `{p['asset_name']}`\n"
                    f"   - **Severity:** `{p['severity'].upper()}` | **CVSS:** `{p['cvss_score']}` | **Priority Score:** `{p['priority_score']}`\n"
                    f"   - **Recommended Action:** {p['remediation_steps'] or 'Apply vendor security update.'}"
                )
                recs.append(f"Patch {p['cve_id']} on {p['asset_name']}")
            reply = "\n\n".join(lines)
        else:
            reply = "No open vulnerabilities currently pending in the remediation queue."

    elif any(k in q for k in ("ip", "failed", "attacker", "brute", "login")):
        events = db.query(SecurityEvent).filter(SecurityEvent.event_type == "auth_failure").all()
        ip_counts = {}
        for ev in events:
            ip_counts[ev.source_ip] = ip_counts.get(ev.source_ip, 0) + 1
        sorted_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)
        if sorted_ips:
            top_ip, count = sorted_ips[0]
            reply = (
                f"### Authentication Failure Analysis:\n"
                f"- **Top Offending Source IP:** `{top_ip}` ({count} failed authentication events)\n"
                f"- **Correlated Pattern:** Consistent with an automated brute-force or credential-stuffing probe.\n"
                f"- **Recommended SOC Action:** Verify firewall perimeter drop rules for `{top_ip}` and confirm MFA enforcement on targeted endpoints."
            )
            recs = [f"Investigate source IP {top_ip}", "Verify firewall rate-limiting"]
        else:
            reply = "No recent authentication failures recorded in the event stream."

    elif any(k in q for k in ("asset", "server", "riskiest", "worst", "endpoint")):
        lines = ["### Asset Threat Exposure Ranking:"]
        for a in ctx["top_risky_assets"]:
            ports_str = ", ".join(str(p.get("port")) for p in a["open_ports"]) if a["open_ports"] else "Standard"
            lines.append(f"- **{a['name']}** (`{a['type']}`, {a['criticality']} criticality) — **Risk Score: {a['risk_score']}/100** (Open Ports: `{ports_str}`)")
            recs.append(f"Audit {a['name']}")
        reply = "\n".join(lines)

    elif any(k in q for k in ("reason", "score", "grade", "calculate", "formula")):
        b = risk.get("breakdown", {})
        reply = (
            f"### Security Risk Score Methodology Breakdown:\n"
            f"- **Overall Risk Score:** **{risk['overall_score']}/100** (Grade **{risk['posture_grade']}**)\n"
            f"- **Asset Exposure Factor:** {b.get('asset_exposure_factor', 0)} / 100 (Weighted asset criticality & host states)\n"
            f"- **Peak Single-Asset Threat:** {b.get('peak_asset_threat', 0)} / 100\n"
            f"- **Vulnerability Pressure:** {b.get('vulnerability_pressure', 0)} / 100 ({ctx['open_vulns_count']} open findings)\n"
            f"- **Active Events Index:** {b.get('active_events_index', 0)} / 100 ({ctx['unack_events_count']} unacknowledged alerts)\n"
            f"- **ML Anomaly Index:** {b.get('ml_anomaly_index', 0)} / 100 (Isolation Forest detection)\n\n"
            f"Formula: `Score = 0.40*(AvgAsset) + 0.25*(MaxAsset) + 0.18*(VulnRisk) + 0.10*(EventRisk) + 0.07*(MLRisk)`"
        )
        recs = ["View detailed calculations in Dashboard", "Recalculate Posture"]

    elif any(k in q for k in ("report", "incident", "investigat")):
        incidents = db.query(Incident).order_by(Incident.created_at.desc()).limit(3).all()
        lines = ["### Incident Status & Investigation Summary:"]
        if incidents:
            for inc in incidents:
                lines.append(f"- **[{inc.incident_number}] {inc.title}** ({inc.severity.upper()}) — Status: `{inc.status}`, Analyst: `{inc.assigned_analyst}`")
        else:
            lines.append("No active security incidents currently open.")
        reply = "\n".join(lines)
        recs = ["Export Executive Incident Report", "Review Incident Timeline"]

    else:
        reply = (
            f"Greetings. I am **ShieldAI**, connected live to your Security Operations telemetry. "
            f"Your organization currently holds a **{risk['risk_level']}** risk rating (**{risk['overall_score']}/100**, Grade **{risk['posture_grade']}**).\n\n"
            f"Monitored telemetry includes **{ctx['total_assets']}** assets, **{ctx['open_vulns_count']}** open CVEs, "
            f"and **{ctx['unack_events_count']}** security events.\n\n"
            f"You can ask me questions such as:\n"
            f"- *'What should I fix first?'*\n"
            f"- *'Which IP generated the most failed logins?'*\n"
            f"- *'Which assets are most at risk?'*\n"
            f"- *'Explain the reason behind the current risk score'* \n"
            f"- *'Generate a security incident report'*"
        )
        recs = ["Ask: What should I fix first?", "Ask: Which IP generated the most failed logins?"]

    return {
        "reply": reply,
        "provider": "ShieldPulse Embedded Rule & Telemetry Engine",
        "recommendations": recs,
        "context_used": {"overall_score": risk["overall_score"], "grade": risk["posture_grade"]},
    }


async def generate_remediation_playbook(db: Session, vuln_id: int) -> Dict[str, Any]:
    v = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not v:
        return {"error": "Vulnerability not found"}
    asset = db.query(Asset).filter(Asset.id == v.asset_id).first()
    os_name = asset.os_version if asset else "Linux/Windows"

    llm_res = await _call_external_llm(
        "You are a senior DevSecOps engineer. Provide a concise 4-step remediation playbook.",
        f"CVE: {v.cve_id}, Title: {v.title}, Asset: {asset.name if asset else 'Server'} ({os_name}), CVSS: {v.cvss_score}. Existing notes: {v.remediation_steps}",
    )
    if llm_res:
        return {
            "vuln_id": v.id,
            "cve_id": v.cve_id,
            "playbook": llm_res["text"],
            "provider": llm_res["provider"],
        }

    steps = [
        f"1. **Exposure Verification on `{asset.name if asset else 'Target'}` ({os_name})**: Confirm installed package version matches {v.cve_id} exploit signatures and ensure a system restore point/snapshot exists.",
        f"2. **Apply Security Remediation**: {v.remediation_steps or 'Install vendor-issued security updates using standard package managers (apt, yum, Windows Update).'}",
        f"3. **Service Validation & Hardening**: Restart the affected service daemon, verify listening sockets with Network Scanner, and confirm `{v.cve_id}` is no longer reachable.",
        "4. **Update Status**: Set status to `Mitigated` in Vulnerability Tracking to immediately trigger dynamic organization risk score reduction.",
    ]
    return {
        "vuln_id": v.id,
        "cve_id": v.cve_id,
        "playbook": "\n\n".join(steps),
        "provider": "ShieldPulse AI Playbook Generator",
    }
