from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class UserBase(BaseModel):
    username: str
    email: str
    full_name: Optional[str] = ""
    role: str = "analyst"  # admin, analyst, viewer


class UserCreate(UserBase):
    password: str


class UserLogin(BaseModel):
    username: str
    password: str


class UserOut(UserBase):
    id: int
    is_active: bool
    created_at: datetime
    last_login: Optional[datetime] = None

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class AssetBase(BaseModel):
    name: str
    hostname: str
    ip_address: str
    asset_type: str = "server"
    os_version: str = "Ubuntu 22.04 LTS"
    criticality: str = "medium"
    owner: str = "IT Operations"
    status: str = "online"


class AssetCreate(AssetBase):
    pass


class AssetUpdate(BaseModel):
    name: Optional[str] = None
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    asset_type: Optional[str] = None
    os_version: Optional[str] = None
    criticality: Optional[str] = None
    owner: Optional[str] = None
    status: Optional[str] = None


class AssetOut(AssetBase):
    id: int
    risk_score: float
    risk_factors: Optional[Dict[str, Any]] = None
    open_ports: Optional[List[Dict[str, Any]]] = []
    detected_services: Optional[List[Dict[str, Any]]] = []
    last_scanned: Optional[datetime] = None
    last_seen: datetime
    created_at: datetime
    open_vulns_count: int = 0
    unack_events_count: int = 0

    model_config = {"from_attributes": True}


class VulnerabilityBase(BaseModel):
    asset_id: int
    cve_id: str
    title: str
    description: str = ""
    severity: str = "medium"
    cvss_score: float = Field(default=5.0, ge=0.0, le=10.0)
    status: str = "open"
    remediation_steps: str = ""
    source: str = "manual"


class VulnerabilityCreate(VulnerabilityBase):
    pass


class VulnerabilityUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    cvss_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    status: Optional[str] = None
    remediation_steps: Optional[str] = None


class VulnerabilityOut(VulnerabilityBase):
    id: int
    discovered_at: datetime
    resolved_at: Optional[datetime] = None
    asset_name: Optional[str] = None
    asset_criticality: Optional[str] = None

    model_config = {"from_attributes": True}


class SecurityEventBase(BaseModel):
    asset_id: Optional[int] = None
    event_type: str
    severity: str = "medium"
    source_ip: str = "0.0.0.0"
    target: str = ""
    user_account: Optional[str] = ""
    message: str
    raw_log: Optional[str] = ""
    log_source: str = "api"
    is_simulated: bool = False


class SecurityEventCreate(SecurityEventBase):
    pass


class SecurityEventOut(SecurityEventBase):
    id: int
    acknowledged: bool
    timestamp: datetime
    asset_name: Optional[str] = None

    model_config = {"from_attributes": True}


class LogIngestBatch(BaseModel):
    source_type: str = "generic"  # windows_event, linux_auth, syslog, generic
    logs: List[Dict[str, Any]]


class ThreatAlertOut(BaseModel):
    id: int
    rule_id: str
    title: str
    description: str
    severity: str
    source_ip: str
    target: str
    confidence_score: float
    status: str
    mitigation_guidance: Optional[str] = ""
    created_at: datetime

    model_config = {"from_attributes": True}


class IncidentBase(BaseModel):
    title: str
    description: str
    severity: str = "high"
    assigned_analyst: str = "Security Analyst"


class IncidentCreate(IncidentBase):
    alert_ids: Optional[List[int]] = []
    event_ids: Optional[List[int]] = []


class IncidentUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None  # New, Investigating, Contained, Resolved, Closed
    assigned_analyst: Optional[str] = None
    investigation_notes: Optional[str] = None
    resolution_details: Optional[str] = None


class IncidentOut(IncidentBase):
    id: int
    incident_number: str
    status: str
    timeline: List[Dict[str, Any]] = []
    investigation_notes: Optional[str] = ""
    evidence_references: Optional[List[Dict[str, Any]]] = []
    resolution_details: Optional[str] = ""
    created_at: datetime
    updated_at: datetime
    closed_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class ScanRequest(BaseModel):
    target: str  # IP address or subnet, e.g. 127.0.0.1 or 192.168.1.15
    asset_id: Optional[int] = None
    scan_type: str = "port_service"  # quick, port_service, comprehensive


class ScanResultOut(BaseModel):
    id: int
    target_spec: str
    scan_type: str
    status: str
    open_ports: List[Dict[str, Any]] = []
    summary: str
    scanned_at: datetime

    model_config = {"from_attributes": True}


class AnomalyPredictionOut(BaseModel):
    id: int
    source_ip: str
    anomaly_score: float
    is_anomaly: bool
    features_used: Dict[str, Any]
    explanation: str
    detected_at: datetime

    model_config = {"from_attributes": True}


class AIChatRequest(BaseModel):
    message: str
    history: Optional[List[dict]] = None


class AIChatResponse(BaseModel):
    reply: str
    provider: str
    recommendations: List[str] = []
    context_used: Optional[Dict[str, Any]] = None
