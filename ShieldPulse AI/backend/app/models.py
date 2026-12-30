from datetime import datetime, timezone
from sqlalchemy import (
    Column,
    Integer,
    String,
    Float,
    Boolean,
    DateTime,
    Text,
    ForeignKey,
    JSON,
)
from sqlalchemy.orm import relationship
from .database import Base


def utcnow():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(60), unique=True, index=True, nullable=False)
    email = Column(String(120), unique=True, index=True, nullable=False)
    hashed_password = Column(String(200), nullable=False)
    role = Column(String(30), nullable=False, default="analyst")  # admin, analyst, viewer
    full_name = Column(String(100), nullable=False, default="")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    last_login = Column(DateTime(timezone=True), nullable=True)


class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    hostname = Column(String(120), nullable=False)
    ip_address = Column(String(45), nullable=False)
    asset_type = Column(String(40), nullable=False, default="server")  # server, workstation, cloud, network, database
    os_version = Column(String(100), nullable=False, default="Ubuntu 22.04 LTS")
    criticality = Column(String(20), nullable=False, default="medium")  # critical, high, medium, low
    owner = Column(String(80), nullable=False, default="IT Operations")
    status = Column(String(20), nullable=False, default="online")  # online, offline, maintenance
    risk_score = Column(Float, nullable=False, default=0.0)
    risk_factors = Column(JSON, nullable=True, default=dict)
    open_ports = Column(JSON, nullable=True, default=list)
    detected_services = Column(JSON, nullable=True, default=list)
    last_scanned = Column(DateTime(timezone=True), nullable=True)
    last_seen = Column(DateTime(timezone=True), default=utcnow)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    vulnerabilities = relationship("Vulnerability", back_populates="asset", cascade="all, delete-orphan")
    events = relationship("SecurityEvent", back_populates="asset", cascade="all, delete-orphan")
    scans = relationship("ScanResult", back_populates="asset", cascade="all, delete-orphan")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    cve_id = Column(String(40), nullable=False, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False, default="")
    severity = Column(String(20), nullable=False, default="medium")  # critical, high, medium, low
    cvss_score = Column(Float, nullable=False, default=5.0)
    status = Column(String(20), nullable=False, default="open")  # open, in_progress, mitigated, accepted
    remediation_steps = Column(Text, nullable=False, default="")
    source = Column(String(40), default="manual")  # manual, nvd, scan
    discovered_at = Column(DateTime(timezone=True), default=utcnow)
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    asset = relationship("Asset", back_populates="vulnerabilities")


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="SET NULL"), nullable=True)
    event_type = Column(String(50), nullable=False, index=True)  # auth_failure, malware_alert, firewall_block, privilege_escalation, anomalous_traffic, policy_violation
    severity = Column(String(20), nullable=False, default="medium")  # critical, high, medium, low, info
    source_ip = Column(String(45), nullable=False, default="0.0.0.0", index=True)
    target = Column(String(120), nullable=False, default="")
    user_account = Column(String(80), nullable=True, default="")
    message = Column(Text, nullable=False)
    raw_log = Column(Text, nullable=True, default="")
    log_source = Column(String(40), default="api")  # api, windows_event, linux_auth, syslog, simulated
    is_simulated = Column(Boolean, default=False)
    acknowledged = Column(Boolean, nullable=False, default=False)
    timestamp = Column(DateTime(timezone=True), default=utcnow, index=True)

    asset = relationship("Asset", back_populates="events")


class ThreatAlert(Base):
    __tablename__ = "threat_alerts"

    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(String(60), nullable=False, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False, default="high")  # critical, high, medium, low
    source_ip = Column(String(45), nullable=False, default="0.0.0.0")
    target = Column(String(120), nullable=False, default="")
    related_event_ids = Column(JSON, nullable=True, default=list)
    confidence_score = Column(Float, default=0.9)
    status = Column(String(30), default="active")  # active, triaged, resolved, false_positive
    mitigation_guidance = Column(Text, nullable=True, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_number = Column(String(30), unique=True, index=True, nullable=False)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False, default="high")  # critical, high, medium, low
    status = Column(String(30), nullable=False, default="New")  # New, Investigating, Contained, Resolved, Closed
    assigned_analyst = Column(String(80), nullable=False, default="Security Analyst")
    timeline = Column(JSON, nullable=True, default=list)  # list of {timestamp, action, user}
    investigation_notes = Column(Text, nullable=True, default="")
    evidence_references = Column(JSON, nullable=True, default=list)
    resolution_details = Column(Text, nullable=True, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    closed_at = Column(DateTime(timezone=True), nullable=True)


class ScanResult(Base):
    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="CASCADE"), nullable=True)
    target_spec = Column(String(120), nullable=False)  # IP or CIDR scanned
    scan_type = Column(String(40), default="port_service")  # port_service, quick, comprehensive
    status = Column(String(30), default="completed")  # running, completed, failed
    open_ports = Column(JSON, default=list)  # [{port, proto, service, version, state}]
    raw_output = Column(Text, default="")
    summary = Column(Text, default="")
    scanned_at = Column(DateTime(timezone=True), default=utcnow)

    asset = relationship("Asset", back_populates="scans")


class AnomalyRecord(Base):
    __tablename__ = "anomaly_records"

    id = Column(Integer, primary_key=True, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    anomaly_score = Column(Float, nullable=False)
    is_anomaly = Column(Boolean, nullable=False, default=True)
    features_used = Column(JSON, nullable=False, default=dict)
    explanation = Column(Text, nullable=False)
    detected_at = Column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, nullable=True)
    username = Column(String(60), nullable=False, default="system")
    action = Column(String(80), nullable=False)
    entity_type = Column(String(50), nullable=False)
    entity_id = Column(String(50), nullable=True)
    details = Column(JSON, nullable=True, default=dict)
    timestamp = Column(DateTime(timezone=True), default=utcnow)


class RiskSnapshot(Base):
    __tablename__ = "risk_snapshots"

    id = Column(Integer, primary_key=True, index=True)
    overall_score = Column(Float, nullable=False)
    asset_risk = Column(Float, nullable=False)
    vuln_risk = Column(Float, nullable=False)
    event_risk = Column(Float, nullable=False)
    anomaly_risk = Column(Float, nullable=False, default=0.0)
    breakdown = Column(JSON, nullable=True, default=dict)
    recorded_at = Column(DateTime(timezone=True), default=utcnow)
