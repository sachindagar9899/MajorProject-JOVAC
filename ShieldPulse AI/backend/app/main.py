import asyncio
import json
import random
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import List, Optional, Set

from fastapi import (
    FastAPI,
    Depends,
    HTTPException,
    Query,
    WebSocket,
    WebSocketDisconnect,
    status,
    Response,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from .database import Base, engine, SessionLocal, get_db
from .models import (
    User,
    Asset,
    Vulnerability,
    SecurityEvent,
    ThreatAlert,
    Incident,
    ScanResult,
    AnomalyRecord,
    AuditLog,
    RiskSnapshot,
)
from .schemas import (
    UserCreate,
    UserLogin,
    UserOut,
    TokenResponse,
    AssetCreate,
    AssetUpdate,
    AssetOut,
    VulnerabilityCreate,
    VulnerabilityUpdate,
    VulnerabilityOut,
    SecurityEventCreate,
    SecurityEventOut,
    LogIngestBatch,
    ThreatAlertOut,
    IncidentCreate,
    IncidentUpdate,
    IncidentOut,
    ScanRequest,
    ScanResultOut,
    AnomalyPredictionOut,
    AIChatRequest,
    AIChatResponse,
)
from .auth import (
    hash_password,
    verify_password,
    create_access_token,
    get_current_user,
    require_role,
)
from .risk_engine import recalculate_all_risks, get_remediation_priorities
from .detection_engine import detection_engine
from .ml_anomaly import ml_detector
from .scanner import scanner_service, nvd_service
from .log_parser import parse_linux_auth_log, parse_windows_event_log
from .ai_analyst import generate_executive_brief, ai_security_chat
from .ai_analyst import generate_executive_brief, ai_security_chat, generate_remediation_playbook
from .reports import build_report_summary, export_vulnerabilities_csv, generate_pdf_report
from .seed import seed_database


# WebSocket Connection Manager for Real-Time SOC Stream
class ConnectionManager:
    def __init__(self):
        self.active_connections: Set[WebSocket] = set()

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.add(websocket)

    def disconnect(self, websocket: WebSocket):
        self.active_connections.discard(websocket)

    async def broadcast(self, message: dict):
        dead_connections = set()
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                dead_connections.add(connection)
        for dead in dead_connections:
            self.active_connections.discard(dead)


ws_manager = ConnectionManager()


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title="ShieldPulse AI — Enterprise Cybersecurity Platform API",
    version="2.0.0",
    description="Enterprise-grade SOC Risk Dashboard, Incident Management, ML Anomaly Detection, and AI Copilot.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.websocket("/ws/telemetry")
async def websocket_telemetry(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            # Keep-alive heartbeat
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)


@app.get("/api/health")
def health_check():
    return {"status": "ok", "service": "ShieldPulse AI Enterprise SOC", "version": "2.0.0"}


# ---------------- AUTHENTICATION ---------------- #
@app.post("/api/auth/register", response_model=UserOut)
def register_user(payload: UserCreate, db: Session = Depends(get_db)):
    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(status_code=400, detail="Username already exists")
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=400, detail="Email already registered")

    user = User(
        username=payload.username,
        email=payload.email,
        hashed_password=hash_password(payload.password),
        full_name=payload.full_name or "",
        role=payload.role if payload.role in ("admin", "analyst", "viewer") else "analyst",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@app.post("/api/auth/login", response_model=TokenResponse)
def login_user(payload: UserLogin, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == payload.username).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    if not user.is_active:
        raise HTTPException(status_code=400, detail="Account is disabled")

    user.last_login = datetime.now(timezone.utc)
    db.commit()

    token = create_access_token({"sub": user.username, "role": user.role})
    return {"access_token": token, "token_type": "bearer", "user": UserOut.model_validate(user)}


@app.get("/api/auth/me", response_model=UserOut)
def get_current_user_profile(user: User = Depends(get_current_user)):
    return user


# ---------------- DASHBOARD & POSTURE ---------------- #
@app.get("/api/dashboard")
def get_dashboard(db: Session = Depends(get_db)):
    risk = recalculate_all_risks(db, record_snapshot=False)
    assets = db.query(Asset).all()
    vulns = db.query(Vulnerability).all()
    events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).all()
    threats = db.query(ThreatAlert).filter(ThreatAlert.status == "active").all()
    incidents = db.query(Incident).all()
    anomalies = db.query(AnomalyRecord).all()
    snapshots = db.query(RiskSnapshot).order_by(RiskSnapshot.recorded_at.asc()).limit(30).all()

    open_vulns = [v for v in vulns if v.status in ("open", "in_progress")]
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in open_vulns:
        s = v.severity.lower()
        if s in sev_counts:
            sev_counts[s] += 1

    event_type_counts = {}
    for e in events:
        event_type_counts[e.event_type] = event_type_counts.get(e.event_type, 0) + 1

    return {
        "risk": risk,
        "kpis": {
            "total_assets": len(assets),
            "online_assets": sum(1 for a in assets if a.status == "online"),
            "open_vulnerabilities": len(open_vulns),
            "critical_vulnerabilities": sev_counts["critical"],
            "unacknowledged_events": sum(1 for e in events if not e.acknowledged),
            "active_threat_rules": len(threats),
            "detected_anomalies": len(anomalies),
            "open_incidents": sum(1 for i in incidents if i.status not in ("Resolved", "Closed")),
            "mitigated_vulnerabilities": sum(1 for v in vulns if v.status == "mitigated"),
        },
        "vulnerability_breakdown": sev_counts,
        "event_breakdown": event_type_counts,
        "risk_trend": [
            {
                "date": s.recorded_at.strftime("%b %d"),
                "overall_score": s.overall_score,
                "asset_risk": s.asset_risk,
                "vuln_risk": s.vuln_risk,
                "event_risk": s.event_risk,
            }
            for s in snapshots
        ],
        "remediation_priorities": get_remediation_priorities(db, limit=6),
        "recent_incidents": [
            {
                "id": i.id,
                "incident_number": i.incident_number,
                "title": i.title,
                "severity": i.severity,
                "status": i.status,
                "assigned_analyst": i.assigned_analyst,
            }
            for i in sorted(incidents, key=lambda x: x.created_at, reverse=True)[:4]
        ],
        "top_risky_assets": [
            {
                "id": a.id,
                "name": a.name,
                "asset_type": a.asset_type,
                "criticality": a.criticality,
                "risk_score": a.risk_score,
                "status": a.status,
                "risk_factors": a.risk_factors,
            }
            for a in sorted(assets, key=lambda x: x.risk_score, reverse=True)[:5]
        ],
    }


# ---------------- ASSETS ---------------- #
@app.get("/api/assets", response_model=List[AssetOut])
def list_assets(
    search: Optional[str] = None,
    asset_type: Optional[str] = None,
    criticality: Optional[str] = None,
    db: Session = Depends(get_db),
):
    recalculate_all_risks(db, record_snapshot=False)
    query = db.query(Asset)
    if asset_type and asset_type != "all":
        query = query.filter(Asset.asset_type == asset_type)
    if criticality and criticality != "all":
        query = query.filter(Asset.criticality == criticality)
    assets = query.order_by(Asset.risk_score.desc()).all()

    if search:
        s = search.lower()
        assets = [
            a for a in assets
            if s in a.name.lower() or s in a.hostname.lower() or s in a.ip_address.lower() or s in a.owner.lower()
        ]

    result = []
    for a in assets:
        out = AssetOut.model_validate(a)
        out.open_vulns_count = sum(1 for v in a.vulnerabilities if v.status in ("open", "in_progress"))
        out.unack_events_count = sum(1 for e in a.events if not e.acknowledged)
        result.append(out)
    return result


@app.post("/api/assets", response_model=AssetOut)
def create_asset(payload: AssetCreate, db: Session = Depends(get_db)):
    asset = Asset(**payload.model_dump())
    db.add(asset)
    db.commit()
    db.refresh(asset)
    recalculate_all_risks(db, record_snapshot=True)
    db.refresh(asset)
    out = AssetOut.model_validate(asset)
    return out


@app.patch("/api/assets/{asset_id}", response_model=AssetOut)
def update_asset(asset_id: int, payload: AssetUpdate, db: Session = Depends(get_db)):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    for k, v in payload.model_dump(exclude_unset=True).items():
        setattr(asset, k, v)
    asset.last_seen = datetime.now(timezone.utc)
    db.commit()
    recalculate_all_risks(db, record_snapshot=False)
    db.refresh(asset)
    out = AssetOut.model_validate(asset)
    out.open_vulns_count = sum(1 for v in asset.vulnerabilities if v.status in ("open", "in_progress"))
    out.unack_events_count = sum(1 for e in asset.events if not e.acknowledged)
    return out


@app.delete("/api/assets/{asset_id}")
def delete_asset(asset_id: int, db: Session = Depends(get_db)):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    db.delete(asset)
    db.commit()
    recalculate_all_risks(db, record_snapshot=True)
    return {"deleted": True, "id": asset_id}


# ---------------- VULNERABILITY MANAGEMENT & NVD ---------------- #
@app.get("/api/vulnerabilities", response_model=List[VulnerabilityOut])
def list_vulnerabilities(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db),
):
    query = db.query(Vulnerability)
    if severity and severity != "all":
        query = query.filter(Vulnerability.severity == severity)
    if status and status != "all":
        query = query.filter(Vulnerability.status == status)
    vulns = query.order_by(Vulnerability.cvss_score.desc()).all()

    if search:
        s = search.lower()
        vulns = [v for v in vulns if s in v.cve_id.lower() or s in v.title.lower()]

    assets_map = {a.id: a for a in db.query(Asset).all()}
    result = []
    for v in vulns:
        out = VulnerabilityOut.model_validate(v)
        asset = assets_map.get(v.asset_id)
        out.asset_name = asset.name if asset else "Unknown"
        out.asset_criticality = asset.criticality if asset else "medium"
        result.append(out)
    return result


@app.post("/api/vulnerabilities", response_model=VulnerabilityOut)
def create_vulnerability(payload: VulnerabilityCreate, db: Session = Depends(get_db)):
    asset = db.query(Asset).filter(Asset.id == payload.asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Target asset not found")
    vuln = Vulnerability(**payload.model_dump())
    db.add(vuln)
    db.commit()
    db.refresh(vuln)
    recalculate_all_risks(db, record_snapshot=True)
    out = VulnerabilityOut.model_validate(vuln)
    out.asset_name = asset.name
    out.asset_criticality = asset.criticality
    return out


@app.patch("/api/vulnerabilities/{vuln_id}", response_model=VulnerabilityOut)
def update_vulnerability(vuln_id: int, payload: VulnerabilityUpdate, db: Session = Depends(get_db)):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    for k, v in payload.model_dump(exclude_unset=True).items():
        setattr(vuln, k, v)
    if payload.status == "mitigated" and vuln.resolved_at is None:
        vuln.resolved_at = datetime.now(timezone.utc)
    elif payload.status in ("open", "in_progress"):
        vuln.resolved_at = None
    db.commit()
    db.refresh(vuln)
    recalculate_all_risks(db, record_snapshot=True)
    asset = db.query(Asset).filter(Asset.id == vuln.asset_id).first()
    out = VulnerabilityOut.model_validate(vuln)
    out.asset_name = asset.name if asset else "Unknown"
    out.asset_criticality = asset.criticality if asset else "medium"
    return out


@app.delete("/api/vulnerabilities/{vuln_id}")
def delete_vulnerability(vuln_id: int, db: Session = Depends(get_db)):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    db.delete(vuln)
    db.commit()
    recalculate_all_risks(db, record_snapshot=True)
    return {"deleted": True, "id": vuln_id}


@app.get("/api/vulnerabilities/nvd/{cve_id}")
async def lookup_nvd_cve(cve_id: str):
    return await nvd_service.search_cve(cve_id)


# ---------------- SECURITY EVENTS & LOG INGESTION ---------------- #
@app.get("/api/events", response_model=List[SecurityEventOut])
def list_events(
    severity: Optional[str] = None,
    acknowledged: Optional[bool] = None,
    source_type: Optional[str] = None,
    db: Session = Depends(get_db),
):
    query = db.query(SecurityEvent)
    if severity and severity != "all":
        query = query.filter(SecurityEvent.severity == severity)
    if acknowledged is not None:
        query = query.filter(SecurityEvent.acknowledged == acknowledged)
    if source_type and source_type != "all":
        query = query.filter(SecurityEvent.log_source == source_type)
    events = query.order_by(SecurityEvent.timestamp.desc()).limit(150).all()

    assets_map = {a.id: a.name for a in db.query(Asset).all()}
    result = []
    for e in events:
        out = SecurityEventOut.model_validate(e)
        out.asset_name = assets_map.get(e.asset_id, "Network Perimeter") if e.asset_id else "Network Perimeter"
        result.append(out)
    return result


@app.post("/api/events", response_model=SecurityEventOut)
async def create_event(payload: SecurityEventCreate, db: Session = Depends(get_db)):
    event = SecurityEvent(**payload.model_dump())
    db.add(event)
    db.commit()
    db.refresh(event)

    # Correlate against detection rules immediately
    detection_engine.evaluate_recent_events(db)
    recalculate_all_risks(db, record_snapshot=False)

    asset = db.query(Asset).filter(Asset.id == event.asset_id).first() if event.asset_id else None
    out = SecurityEventOut.model_validate(event)
    out.asset_name = asset.name if asset else "Network Perimeter"

    # Broadcast event in real time via WebSocket
    await ws_manager.broadcast({
        "type": "NEW_SECURITY_EVENT",
        "event": out.model_dump(mode="json"),
    })
    return out


@app.post("/api/events/ingest")
async def ingest_logs_batch(batch: LogIngestBatch, db: Session = Depends(get_db)):
    """Ingest batches of Linux auth or Windows Event logs from agent collectors."""
    ingested = []
    for item in batch.logs:
        parsed = None
        if batch.source_type == "linux_auth" and isinstance(item, str):
            parsed = parse_linux_auth_log(item)
        elif batch.source_type == "windows_event" and isinstance(item, dict):
            parsed = parse_windows_event_log(item)
        elif isinstance(item, dict):
            parsed = item

        if parsed:
            ev = SecurityEvent(
                event_type=parsed.get("event_type", "system_log"),
                severity=parsed.get("severity", "medium"),
                source_ip=parsed.get("source_ip", "127.0.0.1"),
                target=parsed.get("target", "Host Subsystem"),
                user_account=parsed.get("user_account", ""),
                message=parsed.get("message", "Ingested log message"),
                raw_log=str(parsed.get("raw_log", "")),
                log_source=parsed.get("log_source", batch.source_type),
                is_simulated=False,
                acknowledged=False,
            )
            db.add(ev)
            ingested.append(ev)

    db.commit()
    detection_engine.evaluate_recent_events(db)
    recalculate_all_risks(db, record_snapshot=False)

    await ws_manager.broadcast({
        "type": "BATCH_LOGS_INGESTED",
        "count": len(ingested),
        "source": batch.source_type,
    })
    return {"status": "success", "ingested_count": len(ingested)}


@app.patch("/api/events/{event_id}/acknowledge", response_model=SecurityEventOut)
def toggle_acknowledge_event(event_id: int, db: Session = Depends(get_db)):
    event = db.query(SecurityEvent).filter(SecurityEvent.id == event_id).first()
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    event.acknowledged = not event.acknowledged
    db.commit()
    db.refresh(event)
    recalculate_all_risks(db, record_snapshot=True)
    asset = db.query(Asset).filter(Asset.id == event.asset_id).first() if event.asset_id else None
    out = SecurityEventOut.model_validate(event)
    out.asset_name = asset.name if asset else "Network Perimeter"
    return out


@app.post("/api/events/simulate", response_model=SecurityEventOut)
async def simulate_event(db: Session = Depends(get_db)):
    assets = db.query(Asset).all()
    target_asset = random.choice(assets) if assets else None
    samples = [
        ("auth_failure", "high", "185.220.101.44", "Repeated failed SSH login attempts detected."),
        ("anomalous_traffic", "critical", "45.155.205.91", "Outbound C2 beacon pattern blocked on non-standard port 8443."),
        ("firewall_block", "medium", "103.149.28.12", "Automated vulnerability scanner probe dropped at WAN interface."),
        ("malware_alert", "critical", "10.0.2.44", "Suspicious unsigned binary execution attempt quarantined."),
    ]
    etype, sev, src_ip, msg = random.choice(samples)
    event = SecurityEvent(
        asset_id=target_asset.id if target_asset else None,
        event_type=etype,
        severity=sev,
        source_ip=src_ip,
        target=target_asset.hostname if target_asset else "perimeter-fw",
        user_account="admin",
        message=msg,
        raw_log=f"SIMULATED_ALERT: {msg}",
        log_source="simulated",
        is_simulated=True,
        acknowledged=False,
    )
    db.add(event)
    db.commit()
    db.refresh(event)

    detection_engine.evaluate_recent_events(db)
    recalculate_all_risks(db, record_snapshot=True)

    out = SecurityEventOut.model_validate(event)
    out.asset_name = target_asset.name if target_asset else "Network Perimeter"

    await ws_manager.broadcast({"type": "NEW_SECURITY_EVENT", "event": out.model_dump(mode="json")})
    return out


# ---------------- THREAT DETECTION ENGINE ---------------- #
@app.get("/api/threats", response_model=List[ThreatAlertOut])
def list_threat_alerts(status_filter: Optional[str] = "active", db: Session = Depends(get_db)):
    query = db.query(ThreatAlert)
    if status_filter and status_filter != "all":
        query = query.filter(ThreatAlert.status == status_filter)
    alerts = query.order_by(ThreatAlert.created_at.desc()).all()
    return [ThreatAlertOut.model_validate(a) for a in alerts]


@app.post("/api/threats/evaluate")
def run_threat_evaluation(db: Session = Depends(get_db)):
    alerts = detection_engine.evaluate_recent_events(db)
    return {"evaluated": True, "generated_alerts": len(alerts)}


# ---------------- MACHINE LEARNING ANOMALY DETECTION ---------------- #
@app.get("/api/ml/anomalies", response_model=List[AnomalyPredictionOut])
def get_ml_anomalies(db: Session = Depends(get_db)):
    anomalies = db.query(AnomalyRecord).order_by(AnomalyRecord.detected_at.desc()).limit(50).all()
    return [AnomalyPredictionOut.model_validate(a) for a in anomalies]


@app.post("/api/ml/train-predict")
def train_and_predict_ml(db: Session = Depends(get_db)):
    results = ml_detector.run_detection(db)
    recalculate_all_risks(db, record_snapshot=True)
    return {
        "status": "success",
        "algorithm": "Isolation Forest (Scikit-Learn)",
        "predictions_generated": len(results),
        "anomalies_flagged": sum(1 for r in results if r.is_anomaly),
    }


# ---------------- NETWORK SCANNER (NMAP / SOCKET) ---------------- #
@app.post("/api/scanner/scan", response_model=ScanResultOut)
def run_network_scan(payload: ScanRequest, db: Session = Depends(get_db)):
    scan_data = scanner_service.run_scan(payload.target, payload.scan_type)
    if "error" in scan_data:
        raise HTTPException(status_code=400, detail=scan_data["error"])

    result = ScanResult(
        asset_id=payload.asset_id,
        target_spec=payload.target,
        scan_type=payload.scan_type,
        status="completed",
        open_ports=scan_data.get("open_ports", []),
        raw_output=scan_data.get("raw_output", ""),
        summary=scan_data.get("summary", ""),
        scanned_at=datetime.now(timezone.utc),
    )
    db.add(result)

    # If linked to asset, update asset open ports and timestamp
    if payload.asset_id:
        asset = db.query(Asset).filter(Asset.id == payload.asset_id).first()
        if asset:
            asset.open_ports = scan_data.get("open_ports", [])
            asset.last_scanned = datetime.now(timezone.utc)

    db.commit()
    db.refresh(result)
    recalculate_all_risks(db, record_snapshot=True)
    return ScanResultOut.model_validate(result)


# ---------------- INCIDENT MANAGEMENT ---------------- #
@app.get("/api/incidents", response_model=List[IncidentOut])
def list_incidents(db: Session = Depends(get_db)):
    incidents = db.query(Incident).order_by(Incident.created_at.desc()).all()
    return [IncidentOut.model_validate(i) for i in incidents]


@app.post("/api/incidents", response_model=IncidentOut)
def create_incident(payload: IncidentCreate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    count = db.query(Incident).count() + 1
    inc_num = f"INC-2026-{count:03d}"
    incident = Incident(
        incident_number=inc_num,
        title=payload.title,
        description=payload.description,
        severity=payload.severity,
        status="New",
        assigned_analyst=payload.assigned_analyst or (user.full_name if user else "Security Analyst"),
        timeline=[{
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": "Incident Created",
            "user": user.username if user else "system",
        }],
        evidence_references=[{"alert_ids": payload.alert_ids, "event_ids": payload.event_ids}],
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return IncidentOut.model_validate(incident)


@app.patch("/api/incidents/{incident_id}", response_model=IncidentOut)
def update_incident(incident_id: int, payload: IncidentUpdate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    tl = list(inc.timeline or [])
    for k, v in payload.model_dump(exclude_unset=True).items():
        if getattr(inc, k) != v:
            tl.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "action": f"Changed {k} to '{v}'",
                "user": user.username if user else "analyst",
            })
            setattr(inc, k, v)

    inc.timeline = tl
    if payload.status in ("Resolved", "Closed") and not inc.closed_at:
        inc.closed_at = datetime.now(timezone.utc)

    db.commit()
    db.refresh(inc)
    return IncidentOut.model_validate(inc)


# ---------------- SHIELDAI COPILOT ---------------- #
@app.get("/api/ai/brief")
async def get_ai_brief(db: Session = Depends(get_db)):
    return await generate_executive_brief(db)


@app.post("/api/ai/chat", response_model=AIChatResponse)
async def post_ai_chat(payload: AIChatRequest, db: Session = Depends(get_db)):
    return await ai_security_chat(db, payload.message)


@app.get("/api/ai/remediation/{vuln_id}")
async def get_ai_remediation(vuln_id: int, db: Session = Depends(get_db)):
    res = await generate_remediation_playbook(db, vuln_id)
    if "error" in res:
        raise HTTPException(status_code=404, detail=res["error"])
    return res


# ---------------- REPORTS & EXPORT ---------------- #
@app.post("/api/risk/recalculate")
def trigger_recalculate(db: Session = Depends(get_db)):
    return recalculate_all_risks(db, record_snapshot=True)


@app.get("/api/reports/summary")
def get_report_summary(db: Session = Depends(get_db)):
    return build_report_summary(db)


@app.get("/api/reports/pdf")
def export_pdf_report(db: Session = Depends(get_db)):
    pdf_bytes = generate_pdf_report(db)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=ShieldPulse_Executive_Report.pdf"},
    )


@app.get("/api/reports/export")
def export_report(format: str = Query(default="csv", pattern="^(csv|json)$"), db: Session = Depends(get_db)):
    if format == "csv":
        csv_data = export_vulnerabilities_csv(db)
        return PlainTextResponse(
            content=csv_data,
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=shieldpulse_vulnerabilities.csv"},
        )
    return build_report_summary(db)
