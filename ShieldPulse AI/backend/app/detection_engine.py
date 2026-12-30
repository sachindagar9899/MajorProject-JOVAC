from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Tuple
from sqlalchemy.orm import Session
from .models import SecurityEvent, ThreatAlert


class DetectionEngine:
    """Configurable correlation rules for security event streams."""

    def __init__(self):
        # Configurable detection thresholds
        self.brute_force_threshold = 4  # >= 4 failures in 5 min
        self.brute_force_window_minutes = 5
        self.spraying_user_threshold = 3  # same IP targeting >= 3 different users
        self.repeated_anomaly_threshold = 3

    def evaluate_recent_events(self, db: Session, lookback_minutes: int = 15) -> List[ThreatAlert]:
        """Correlate events in sliding time window against detection rules without executing destructive actions."""
        now = datetime.now(timezone.utc)
        start_time = now - timedelta(minutes=lookback_minutes)

        events = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.timestamp >= start_time)
            .order_by(SecurityEvent.timestamp.desc())
            .all()
        )

        generated_alerts: List[ThreatAlert] = []

        # 1. Brute-Force Rule: 4+ auth failures from same IP within time window
        ip_failures: Dict[str, List[SecurityEvent]] = {}
        for ev in events:
            if ev.event_type == "auth_failure":
                ip_failures.setdefault(ev.source_ip, []).append(ev)

        for ip, fail_list in ip_failures.items():
            if len(fail_list) >= self.brute_force_threshold and ip not in ("0.0.0.0", "127.0.0.1"):
                existing = (
                    db.query(ThreatAlert)
                    .filter(
                        ThreatAlert.rule_id == "RULE_BRUTE_FORCE",
                        ThreatAlert.source_ip == ip,
                        ThreatAlert.status == "active",
                    )
                    .first()
                )
                if not existing:
                    alert = ThreatAlert(
                        rule_id="RULE_BRUTE_FORCE",
                        title=f"Brute-Force Attack Detected from {ip}",
                        description=(
                            f"Detected {len(fail_list)} failed authentication attempts within "
                            f"{self.brute_force_window_minutes} minutes from source IP {ip}."
                        ),
                        severity="high" if len(fail_list) < 8 else "critical",
                        source_ip=ip,
                        target=fail_list[0].target,
                        related_event_ids=[e.id for e in fail_list[:10]],
                        confidence_score=0.92,
                        status="active",
                        mitigation_guidance=(
                            f"Review firewall rules to rate-limit/restrict IP {ip}. Verify target "
                            f"account status and enforce MFA immediately."
                        ),
                        created_at=now,
                    )
                    db.add(alert)
                    generated_alerts.append(alert)

        # 2. Password Spraying Rule: Same source IP targeting multiple unique user accounts
        for ip, fail_list in ip_failures.items():
            targeted_users = {e.user_account for e in fail_list if e.user_account}
            if len(targeted_users) >= self.spraying_user_threshold and ip not in ("0.0.0.0", "127.0.0.1"):
                existing = (
                    db.query(ThreatAlert)
                    .filter(
                        ThreatAlert.rule_id == "RULE_PASSWORD_SPRAYING",
                        ThreatAlert.source_ip == ip,
                        ThreatAlert.status == "active",
                    )
                    .first()
                )
                if not existing:
                    alert = ThreatAlert(
                        rule_id="RULE_PASSWORD_SPRAYING",
                        title=f"Password Spraying Campaign from {ip}",
                        description=(
                            f"Source IP {ip} attempted logins against multiple distinct accounts: "
                            f"{', '.join(list(targeted_users)[:4])}."
                        ),
                        severity="critical",
                        source_ip=ip,
                        target="Identity Infrastructure",
                        related_event_ids=[e.id for e in fail_list[:10]],
                        confidence_score=0.95,
                        status="active",
                        mitigation_guidance="Audit compromised account credentials, force password resets, and block external spray attempts.",
                        created_at=now,
                    )
                    db.add(alert)
                    generated_alerts.append(alert)

        # 3. Privilege Escalation Rule: High-severity privilege change event
        priv_events = [e for e in events if e.event_type == "privilege_escalation" and e.severity in ("high", "critical")]
        for pev in priv_events:
            existing = (
                db.query(ThreatAlert)
                .filter(
                    ThreatAlert.rule_id == "RULE_PRIV_ESCALATION",
                    ThreatAlert.source_ip == pev.source_ip,
                    ThreatAlert.status == "active",
                )
                .first()
            )
            if not existing:
                alert = ThreatAlert(
                    rule_id="RULE_PRIV_ESCALATION",
                    title=f"Suspicious Privilege Escalation on {pev.target}",
                    description=f"Privilege modification detected: {pev.message}",
                    severity="high",
                    source_ip=pev.source_ip,
                    target=pev.target,
                    related_event_ids=[pev.id],
                    confidence_score=0.88,
                    status="active",
                    mitigation_guidance="Verify whether this privilege escalation was authorized under scheduled maintenance.",
                    created_at=now,
                )
                db.add(alert)
                generated_alerts.append(alert)

        # 4. Critical Malware / Endpoint Isolation Rule
        malware_events = [e for e in events if e.event_type == "malware_alert" and e.severity == "critical"]
        for mev in malware_events:
            existing = (
                db.query(ThreatAlert)
                .filter(
                    ThreatAlert.rule_id == "RULE_ENDPOINT_MALWARE",
                    ThreatAlert.target == mev.target,
                    ThreatAlert.status == "active",
                )
                .first()
            )
            if not existing:
                alert = ThreatAlert(
                    rule_id="RULE_ENDPOINT_MALWARE",
                    title=f"Critical Endpoint Threat Alert on {mev.target}",
                    description=f"EDR alert detected: {mev.message}",
                    severity="critical",
                    source_ip=mev.source_ip,
                    target=mev.target,
                    related_event_ids=[mev.id],
                    confidence_score=0.98,
                    status="active",
                    mitigation_guidance="Isolate infected endpoint from the network segment and collect forensic memory image.",
                    created_at=now,
                )
                db.add(alert)
                generated_alerts.append(alert)

        if generated_alerts:
            db.commit()

        return generated_alerts


detection_engine = DetectionEngine()
