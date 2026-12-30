from datetime import datetime, timezone
from typing import Dict, List, Any
from sqlalchemy.orm import Session
from .models import Asset, Vulnerability, SecurityEvent, RiskSnapshot, ThreatAlert, AnomalyRecord

CRITICALITY_WEIGHT = {
    "critical": 1.35,
    "high": 1.15,
    "medium": 1.0,
    "low": 0.75,
}

SEVERITY_SCORE = {
    "critical": 26.0,
    "high": 16.0,
    "medium": 8.0,
    "low": 3.0,
    "info": 0.5,
}


def compute_asset_risk(asset: Asset, vulns: List[Vulnerability], events: List[SecurityEvent]) -> Dict[str, Any]:
    """Compute normalized 0-100 risk score and explainable contributing factors for a single asset."""
    open_vulns = [v for v in vulns if v.status in ("open", "in_progress")]
    unack_events = [e for e in events if not e.acknowledged]

    vuln_points = 0.0
    for v in open_vulns:
        base = SEVERITY_SCORE.get(v.severity.lower(), 6.0)
        cvss_factor = (v.cvss_score or 5.0) / 10.0
        status_factor = 0.65 if v.status == "in_progress" else 1.0
        vuln_points += base * (0.6 + 0.6 * cvss_factor) * status_factor

    event_points = 0.0
    for e in unack_events:
        event_points += SEVERITY_SCORE.get(e.severity.lower(), 4.0) * 0.65

    crit_mult = CRITICALITY_WEIGHT.get(asset.criticality.lower(), 1.0)
    raw = (vuln_points + event_points) * crit_mult
    offline_penalty = 0.0
    if asset.status == "offline" and asset.criticality in ("critical", "high"):
        offline_penalty = 8.0
        raw += offline_penalty

    # Exposure factor from open internet-accessible ports (e.g. 22, 3389, 445, 8080)
    exposure_penalty = 0.0
    if asset.open_ports:
        risky_ports = {22, 3389, 445, 1433, 3306}
        detected = [p.get("port") for p in asset.open_ports if isinstance(p, dict)]
        if any(rp in detected for rp in risky_ports):
            exposure_penalty = 5.0
            raw += exposure_penalty

    final_score = round(min(100.0, raw), 1)

    factors = {
        "vulnerability_impact": round(vuln_points * crit_mult, 1),
        "active_events_impact": round(event_points * crit_mult, 1),
        "criticality_multiplier": crit_mult,
        "offline_penalty": offline_penalty,
        "exposure_penalty": exposure_penalty,
        "open_vuln_count": len(open_vulns),
        "active_alerts_count": len(unack_events),
    }

    return {"score": final_score, "factors": factors}


def risk_level_from_score(score: float) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Moderate"
    return "Low"


def posture_grade_from_score(score: float) -> str:
    if score < 15:
        return "A"
    if score < 30:
        return "B"
    if score < 50:
        return "C"
    if score < 75:
        return "D"
    return "F"


def recalculate_all_risks(db: Session, record_snapshot: bool = False) -> Dict[str, Any]:
    assets = db.query(Asset).all()
    all_vulns = db.query(Vulnerability).all()
    all_events = db.query(SecurityEvent).all()
    active_threats = db.query(ThreatAlert).filter(ThreatAlert.status == "active").all()
    recent_anomalies = db.query(AnomalyRecord).filter(AnomalyRecord.is_anomaly == True).all()

    vulns_by_asset: Dict[int, List[Vulnerability]] = {}
    for v in all_vulns:
        vulns_by_asset.setdefault(v.asset_id, []).append(v)

    events_by_asset: Dict[int, List[SecurityEvent]] = {}
    unassigned_events: List[SecurityEvent] = []
    for e in all_events:
        if e.asset_id is not None:
            events_by_asset.setdefault(e.asset_id, []).append(e)
        else:
            unassigned_events.append(e)

    asset_scores = []
    for asset in assets:
        res = compute_asset_risk(
            asset,
            vulns_by_asset.get(asset.id, []),
            events_by_asset.get(asset.id, []),
        )
        asset.risk_score = res["score"]
        asset.risk_factors = res["factors"]
        asset_scores.append((res["score"], CRITICALITY_WEIGHT.get(asset.criticality.lower(), 1.0)))

    if asset_scores:
        weighted_sum = sum(s * w for s, w in asset_scores)
        total_weight = sum(w for _, w in asset_scores)
        avg_asset_risk = weighted_sum / total_weight
        max_asset_risk = max(s for s, _ in asset_scores)
    else:
        avg_asset_risk = 0.0
        max_asset_risk = 0.0

    open_vulns = [v for v in all_vulns if v.status in ("open", "in_progress")]
    crit_high_vulns = sum(1 for v in open_vulns if v.severity in ("critical", "high"))
    vuln_risk = min(100.0, len(open_vulns) * 5.0 + crit_high_vulns * 7.5)

    unack_events = [e for e in all_events if not e.acknowledged]
    crit_high_events = sum(1 for e in unack_events if e.severity in ("critical", "high"))
    threat_boost = min(20.0, len(active_threats) * 4.0)
    event_risk = min(100.0, len(unack_events) * 3.5 + crit_high_events * 6.0 + threat_boost)

    # ML Anomaly Risk Component
    anomaly_risk = min(100.0, len(recent_anomalies) * 8.5)

    # Composite normalized posture score (0-100)
    overall_score = round(
        min(100.0, 0.40 * avg_asset_risk + 0.25 * max_asset_risk + 0.18 * vuln_risk + 0.10 * event_risk + 0.07 * anomaly_risk),
        1,
    )

    breakdown = {
        "asset_exposure_factor": round(avg_asset_risk, 1),
        "peak_asset_threat": round(max_asset_risk, 1),
        "vulnerability_pressure": round(vuln_risk, 1),
        "active_events_index": round(event_risk, 1),
        "ml_anomaly_index": round(anomaly_risk, 1),
    }

    if record_snapshot:
        snapshot = RiskSnapshot(
            overall_score=overall_score,
            asset_risk=round(avg_asset_risk, 1),
            vuln_risk=round(vuln_risk, 1),
            event_risk=round(event_risk, 1),
            anomaly_risk=round(anomaly_risk, 1),
            breakdown=breakdown,
            recorded_at=datetime.now(timezone.utc),
        )
        db.add(snapshot)

    db.commit()

    return {
        "overall_score": overall_score,
        "risk_level": risk_level_from_score(overall_score),
        "posture_grade": posture_grade_from_score(overall_score),
        "asset_risk": round(avg_asset_risk, 1),
        "vuln_risk": round(vuln_risk, 1),
        "event_risk": round(event_risk, 1),
        "anomaly_risk": round(anomaly_risk, 1),
        "breakdown": breakdown,
    }


def get_remediation_priorities(db: Session, limit: int = 10) -> List[Dict[str, Any]]:
    """Rank open vulnerabilities by business criticality, exploitability, and CVSS."""
    open_vulns = (
        db.query(Vulnerability)
        .filter(Vulnerability.status.in_(["open", "in_progress"]))
        .all()
    )
    assets_map = {a.id: a for a in db.query(Asset).all()}

    priorities = []
    for v in open_vulns:
        asset = assets_map.get(v.asset_id)
        crit = asset.criticality if asset else "medium"
        crit_w = CRITICALITY_WEIGHT.get(crit.lower(), 1.0)
        sev_w = SEVERITY_SCORE.get(v.severity.lower(), 8.0)
        priority_score = round((v.cvss_score * 6.5 + sev_w) * crit_w, 1)
        priorities.append(
            {
                "vuln_id": v.id,
                "cve_id": v.cve_id,
                "title": v.title,
                "severity": v.severity,
                "cvss_score": v.cvss_score,
                "status": v.status,
                "asset_id": v.asset_id,
                "asset_name": asset.name if asset else "Unknown",
                "asset_criticality": crit,
                "priority_score": priority_score,
                "estimated_risk_reduction": round(min(25.0, priority_score * 0.22), 1),
                "remediation_steps": v.remediation_steps,
            }
        )

    priorities.sort(key=lambda x: x["priority_score"], reverse=True)
    return priorities[:limit]
