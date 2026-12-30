from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session
from .models import Asset, Vulnerability, SecurityEvent, RiskSnapshot, User, ThreatAlert, Incident, AnomalyRecord
from .auth import hash_password
from .risk_engine import recalculate_all_risks
from .ml_anomaly import ml_detector
from .detection_engine import detection_engine


def seed_database(db: Session) -> None:
    # 1. Seed Default Administrative & Analyst Users
    if db.query(User).count() == 0:
        admin_user = User(
            username="admin",
            email="admin@shieldpulse.local",
            hashed_password=hash_password("Admin@12345"),
            role="admin",
            full_name="Lead Security Architect",
            is_active=True,
        )
        analyst_user = User(
            username="analyst",
            email="analyst@shieldpulse.local",
            hashed_password=hash_password("Analyst@12345"),
            role="analyst",
            full_name="SOC Tier-2 Analyst",
            is_active=True,
        )
        viewer_user = User(
            username="viewer",
            email="viewer@shieldpulse.local",
            hashed_password=hash_password("Viewer@12345"),
            role="viewer",
            full_name="Compliance Auditor",
            is_active=True,
        )
        db.add_all([admin_user, analyst_user, viewer_user])
        db.commit()

    if db.query(Asset).count() > 0:
        return

    now = datetime.now(timezone.utc)

    # 2. Seed Assets with open ports & service signatures
    assets = [
        Asset(
            name="Prod Web App Server",
            hostname="web-prod-01.acme.local",
            ip_address="10.0.1.15",
            asset_type="server",
            os_version="Ubuntu 22.04 LTS",
            criticality="critical",
            owner="Platform Team",
            status="online",
            open_ports=[{"port": 22, "service": "SSH", "state": "open"}, {"port": 80, "service": "HTTP", "state": "open"}, {"port": 443, "service": "HTTPS", "state": "open"}],
            detected_services=[{"service": "nginx/1.18.0", "port": 80}, {"service": "OpenSSH 8.9p1", "port": 22}],
            last_seen=now - timedelta(minutes=2),
        ),
        Asset(
            name="Customer PostgreSQL DB",
            hostname="db-prod-01.acme.local",
            ip_address="10.0.1.22",
            asset_type="database",
            os_version="PostgreSQL 15 / Debian 12",
            criticality="critical",
            owner="Data Engineering",
            status="online",
            open_ports=[{"port": 5432, "service": "PostgreSQL", "state": "open"}],
            detected_services=[{"service": "PostgreSQL Database Server 15.3", "port": 5432}],
            last_seen=now - timedelta(minutes=1),
        ),
        Asset(
            name="Perimeter Firewall",
            hostname="fw-edge-01.acme.local",
            ip_address="192.168.1.1",
            asset_type="network",
            os_version="pfSense 2.7.2",
            criticality="critical",
            owner="Network Ops",
            status="online",
            open_ports=[{"port": 443, "service": "pfSense WebGUI", "state": "open"}],
            last_seen=now - timedelta(minutes=1),
        ),
        Asset(
            name="Finance & Payroll Workstation",
            hostname="fin-ws-04.acme.local",
            ip_address="10.0.2.44",
            asset_type="workstation",
            os_version="Windows 11 Pro 23H2",
            criticality="high",
            owner="Finance Dept",
            status="online",
            open_ports=[{"port": 445, "service": "SMB", "state": "open"}, {"port": 3389, "service": "RDP", "state": "open"}],
            last_seen=now - timedelta(minutes=8),
        ),
        Asset(
            name="AWS S3 & IAM Gateway",
            hostname="cloud-iam-gw.acme.local",
            ip_address="10.0.1.99",
            asset_type="cloud",
            os_version="AWS Linux 2023",
            criticality="high",
            owner="Cloud Ops",
            status="online",
            open_ports=[{"port": 443, "service": "HTTPS", "state": "open"}],
            last_seen=now - timedelta(minutes=4),
        ),
        Asset(
            name="HR Onboarding Laptop",
            hostname="hr-lt-09.acme.local",
            ip_address="10.0.3.18",
            asset_type="workstation",
            os_version="macOS 14.5 Sonoma",
            criticality="medium",
            owner="Human Resources",
            status="online",
            last_seen=now - timedelta(minutes=25),
        ),
        Asset(
            name="Internal Git & CI Runner",
            hostname="ci-runner-02.acme.local",
            ip_address="10.0.1.50",
            asset_type="server",
            os_version="Ubuntu 20.04 LTS",
            criticality="high",
            owner="DevOps",
            status="maintenance",
            open_ports=[{"port": 22, "service": "SSH", "state": "open"}, {"port": 8080, "service": "Jenkins/CI", "state": "open"}],
            last_seen=now - timedelta(hours=2),
        ),
        Asset(
            name="Office Guest Wi-Fi AP",
            hostname="ap-guest-01.acme.local",
            ip_address="192.168.10.2",
            asset_type="network",
            os_version="UniFi OS 3.2",
            criticality="low",
            owner="IT Operations",
            status="online",
            last_seen=now - timedelta(minutes=5),
        ),
    ]
    db.add_all(assets)
    db.flush()

    # 3. Seed Vulnerabilities
    vulns = [
        Vulnerability(
            asset_id=assets[0].id,
            cve_id="CVE-2024-6387",
            title="OpenSSH regreSSHion Remote Code Execution",
            description="Unauthenticated RCE vulnerability in OpenSSH server (sshd) on glibc-based Linux systems.",
            severity="critical",
            cvss_score=9.8,
            status="open",
            remediation_steps="Run `sudo apt update && sudo apt install --only-upgrade openssh-server` and restart sshd.",
            source="nvd",
            discovered_at=now - timedelta(days=3),
        ),
        Vulnerability(
            asset_id=assets[0].id,
            cve_id="CVE-2024-21626",
            title="runc Container Escape via Working Directory",
            description="Leaky file descriptor in runc allows container breakout to host filesystem.",
            severity="high",
            cvss_score=8.6,
            status="in_progress",
            remediation_steps="Upgrade Docker Engine / containerd / runc to patched release >= 1.1.12.",
            source="nvd",
            discovered_at=now - timedelta(days=5),
        ),
        Vulnerability(
            asset_id=assets[1].id,
            cve_id="CVE-2024-7348",
            title="PostgreSQL pg_dump Time-of-Check Privilege Escalation",
            description="Race condition in pg_dump allows arbitrary SQL execution as superuser.",
            severity="high",
            cvss_score=8.8,
            status="open",
            remediation_steps="Upgrade PostgreSQL 15 to 15.8+ and restrict superuser backup schedules.",
            source="nvd",
            discovered_at=now - timedelta(days=2),
        ),
        Vulnerability(
            asset_id=assets[2].id,
            cve_id="CVE-2024-3400",
            title="Edge Firewall VPN Gateway Command Injection",
            description="Improper input validation in remote management interface.",
            severity="critical",
            cvss_score=9.4,
            status="open",
            remediation_steps="Apply vendor hotfix and restrict management UI to internal management VPN.",
            source="nvd",
            discovered_at=now - timedelta(days=1),
        ),
        Vulnerability(
            asset_id=assets[3].id,
            cve_id="CVE-2024-38077",
            title="Windows Remote Desktop Licensing Service RCE",
            description="Pre-authentication heap overflow in Windows RD Licensing Service.",
            severity="critical",
            cvss_score=9.8,
            status="open",
            remediation_steps="Install Microsoft Security Update KB5040442 and disable unused RDL service.",
            source="nvd",
            discovered_at=now - timedelta(days=4),
        ),
        Vulnerability(
            asset_id=assets[3].id,
            cve_id="CVE-2024-43451",
            title="NTLM Hash Disclosure Spoofing Vulnerability",
            description="Minimal user interaction with malicious file leaks NTLMv2 hash.",
            severity="medium",
            cvss_score=6.5,
            status="open",
            remediation_steps="Apply Windows Security Update and block outbound SMB (port 445) at firewall.",
            source="nvd",
            discovered_at=now - timedelta(days=6),
        ),
        Vulnerability(
            asset_id=assets[4].id,
            cve_id="CVE-2024-45337",
            title="Misconfigured IAM Role Trust Policy",
            description="Overly permissive wildcard principal on staging S3 read-write role.",
            severity="high",
            cvss_score=7.9,
            status="open",
            remediation_steps="Scope IAM trust policy to specific AWS account IDs and enforce MFA condition.",
            source="scan",
            discovered_at=now - timedelta(days=7),
        ),
        Vulnerability(
            asset_id=assets[5].id,
            cve_id="CVE-2024-40829",
            title="Outdated macOS WebKit Rendering Flaw",
            description="Processing malicious web content may lead to arbitrary code execution.",
            severity="medium",
            cvss_score=6.1,
            status="mitigated",
            remediation_steps="Updated macOS to 14.6.1 via MDM.",
            source="nvd",
            discovered_at=now - timedelta(days=10),
            resolved_at=now - timedelta(days=2),
        ),
    ]
    db.add_all(vulns)

    # 4. Seed Security Events (with clearly marked log sources & simulation flags)
    events = [
        SecurityEvent(
            asset_id=assets[0].id,
            event_type="auth_failure",
            severity="high",
            source_ip="185.220.101.44",
            target="web-prod-01 (SSH)",
            user_account="root",
            message="Repeated failed SSH password attempts for user 'root' from known Tor exit node.",
            log_source="linux_auth",
            is_simulated=False,
            acknowledged=False,
            timestamp=now - timedelta(minutes=4),
        ),
        SecurityEvent(
            asset_id=assets[0].id,
            event_type="auth_failure",
            severity="high",
            source_ip="185.220.101.44",
            target="web-prod-01 (SSH)",
            user_account="admin",
            message="Continued dictionary probe targeting account 'admin' on port 22.",
            log_source="linux_auth",
            is_simulated=False,
            acknowledged=False,
            timestamp=now - timedelta(minutes=3),
        ),
        SecurityEvent(
            asset_id=assets[0].id,
            event_type="auth_failure",
            severity="high",
            source_ip="185.220.101.44",
            target="web-prod-01 (SSH)",
            user_account="deploy",
            message="SSH authentication failure for user 'deploy'.",
            log_source="linux_auth",
            is_simulated=False,
            acknowledged=False,
            timestamp=now - timedelta(minutes=2),
        ),
        SecurityEvent(
            asset_id=assets[0].id,
            event_type="auth_failure",
            severity="high",
            source_ip="185.220.101.44",
            target="web-prod-01 (SSH)",
            user_account="ubuntu",
            message="SSH authentication failure for user 'ubuntu'.",
            log_source="linux_auth",
            is_simulated=False,
            acknowledged=False,
            timestamp=now - timedelta(minutes=1),
        ),
        SecurityEvent(
            asset_id=assets[3].id,
            event_type="malware_alert",
            severity="critical",
            source_ip="10.0.2.44",
            target="fin-ws-04.acme.local",
            user_account="finance_user",
            message="Windows Defender quarantined suspicious payload 'invoice_macro.ps1'.",
            log_source="windows_event",
            is_simulated=False,
            acknowledged=False,
            timestamp=now - timedelta(minutes=20),
        ),
        SecurityEvent(
            asset_id=assets[6].id,
            event_type="privilege_escalation",
            severity="high",
            source_ip="10.0.1.50",
            target="ci-runner-02",
            user_account="gitlab-runner",
            message="Service account 'gitlab-runner' executed unauthorized sudoers alteration.",
            log_source="linux_auth",
            is_simulated=False,
            acknowledged=False,
            timestamp=now - timedelta(hours=1),
        ),
        SecurityEvent(
            asset_id=assets[2].id,
            event_type="firewall_block",
            severity="medium",
            source_ip="91.240.118.172",
            target="fw-edge-01 (WAN)",
            message="Blocked TCP port scan targeting ports 445, 3389, and 5432.",
            log_source="syslog",
            is_simulated=False,
            acknowledged=False,
            timestamp=now - timedelta(hours=2),
        ),
    ]
    db.add_all(events)
    db.flush()

    # 5. Seed Correlated Threat Alerts & Incident
    threat = ThreatAlert(
        rule_id="RULE_BRUTE_FORCE",
        title="Brute-Force & Password Spray Detected from 185.220.101.44",
        description="4 failed login attempts across multiple accounts detected within 5 minutes.",
        severity="high",
        source_ip="185.220.101.44",
        target="web-prod-01 (SSH)",
        related_event_ids=[events[0].id, events[1].id, events[2].id, events[3].id],
        confidence_score=0.94,
        status="active",
        mitigation_guidance="Enforce firewall rate limiting on WAN interface and verify SSH key-only auth.",
        created_at=now - timedelta(minutes=1),
    )
    db.add(threat)
    db.flush()

    incident = Incident(
        incident_number="INC-2026-001",
        title="Suspicious SSH Brute-Force & Multi-Account Spray",
        description="External threat actor attempting automated password spray on Prod Web App Server.",
        severity="high",
        status="Investigating",
        assigned_analyst="SOC Tier-2 Analyst",
        timeline=[
            {"timestamp": (now - timedelta(minutes=4)).isoformat(), "action": "Incident Created from Threat Alert", "user": "System"},
            {"timestamp": (now - timedelta(minutes=2)).isoformat(), "action": "Assigned to Analyst for triage", "user": "admin"},
        ],
        investigation_notes="Investigating external IP 185.220.101.44. Checked firewall logs, multiple login failures observed.",
        evidence_references=[{"type": "threat_alert", "id": threat.id}, {"type": "source_ip", "ip": "185.220.101.44"}],
        created_at=now - timedelta(minutes=4),
        updated_at=now - timedelta(minutes=2),
    )
    db.add(incident)

    # 6. Seed 14-day Risk Trend Snapshots
    trend_scores = [68.0, 66.5, 65.0, 69.2, 64.0, 62.5, 60.8, 59.0, 63.4, 61.0, 58.5, 57.2, 56.0]
    for i, sc in enumerate(trend_scores):
        days_ago = len(trend_scores) - i
        db.add(
            RiskSnapshot(
                overall_score=sc,
                asset_risk=round(sc * 0.92, 1),
                vuln_risk=round(min(100.0, sc * 1.05), 1),
                event_risk=round(sc * 0.78, 1),
                anomaly_risk=round(sc * 0.4, 1),
                breakdown={"asset_exposure": round(sc * 0.9, 1), "vuln_pressure": round(sc, 1)},
                recorded_at=now - timedelta(days=days_ago),
            )
        )

    db.commit()

    # Run ML detector and detection engine initially
    ml_detector.run_detection(db)
    detection_engine.evaluate_recent_events(db)
    recalculate_all_risks(db, record_snapshot=True)
