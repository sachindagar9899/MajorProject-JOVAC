# <div align="center">SHIELDPULSE AI</div>

<div align="center">

### Autonomous Cyber Defense Command Center

[![Platform](https://img.shields.io/badge/Platform-Cybersecurity-00F5D4?style=for-the-badge)](.)
[![Backend](https://img.shields.io/badge/Backend-FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](backend)
[![Frontend](https://img.shields.io/badge/Frontend-React-61DAFB?style=for-the-badge&logo=react&logoColor=0B1220)](frontend)
[![Database](https://img.shields.io/badge/Data-SQLite%20%7C%20PostgreSQL-336791?style=for-the-badge&logo=postgresql&logoColor=white)](docker-compose.yml)
[![Deployment](https://img.shields.io/badge/Deploy-Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white)](docker-compose.yml)

**Detect. Analyze. Respond. Adapt.**

An AI-assisted cybersecurity operations platform that converts raw assets, vulnerabilities,
security events, and network intelligence into one real-time risk command center.

</div>

---

## `SYSTEM OVERVIEW`

ShieldPulse AI is a full-stack Security Operations Center (SOC) platform built for
security teams and modern enterprise environments. It brings inventory, threat detection,
machine learning, incident response, vulnerability intelligence, reporting, and AI-assisted
analysis into a unified cyber command interface.

```
ASSET TELEMETRY ─┐
SECURITY LOGS  ──┼──> DETECTION CORE ──> RISK ENGINE ──> SOC COMMAND CENTER
NETWORK SCANS  ──┤          │                │                  │
VULNERABILITY  ──┘          ├── ML MODEL     ├── 0–100 SCORE   ├── INCIDENTS
                            └── CORRELATION  └── POSTURE GRADE └── SHIELD AI
```

---

## `CORE MODULES`

| Module | Mission |
|---|---|
| **SOC Overview** | Live risk posture, 14-day telemetry, severity distribution, and executive briefing |
| **Asset Intelligence** | Discover and classify servers, endpoints, databases, firewalls, and cloud assets |
| **Vulnerability Matrix** | Track CVEs, CVSS scores, remediation status, and NIST NVD intelligence |
| **Threat Detection** | Correlate brute force, password spraying, privilege escalation, and malware signals |
| **Behavioral ML** | Isolation Forest anomaly detection across multidimensional security behavior |
| **Network Scanner** | Nmap discovery with a safe private-network and localhost socket fallback |
| **Incident Response** | Investigate, contain, resolve, and audit security incidents |
| **ShieldAI Copilot** | Context-aware answers, remediation priorities, executive summaries, and playbooks |
| **Evidence & Reports** | PDF reports, CSV exports, JSON exports, immutable activity logs |

---

## `CAPABILITY MATRIX`

- **Dynamic risk engine** — normalizes organizational risk to `0–100` and assigns grades `A–F`
- **Real-time telemetry** — WebSocket-powered event streaming at `/ws/telemetry`
- **Role-aware security** — JWT authentication with `Admin`, `Analyst`, and `Viewer` roles
- **Live log ingestion** — REST, Linux authentication logs, Windows events, and external collectors
- **Threat correlation** — sliding-window rules for high-confidence attack patterns
- **Machine learning** — Scikit-Learn Isolation Forest with human-readable anomaly rationales
- **Authorized scanning** — restricted discovery for localhost and approved private subnets
- **NIST integration** — live National Vulnerability Database lookup support
- **AI fallback** — ShieldAI works locally even without OpenAI or Gemini credentials
- **Container deployment** — PostgreSQL, FastAPI, and Nginx React UI in Docker Compose

---

## `TECHNOLOGY STACK`

| Layer | Technologies |
|---|---|
| **Interface** | React 18, Vite 6, Chart.js, Lucide React |
| **API** | Python 3.12, FastAPI, WebSockets, Pydantic |
| **Data** | SQLAlchemy 2, SQLite, PostgreSQL 16 |
| **Security** | JWT, PyJWT, bcrypt, role-based access control |
| **Intelligence** | Scikit-Learn, Isolation Forest, NumPy |
| **Reports** | ReportLab PDF, CSV, JSON |
| **Operations** | Docker, Docker Compose, Nginx |

---

## `SYSTEM ARCHITECTURE`

```text
                         ┌─────────────────────────┐
                         │      Nginx / Vite        │
                         │  React SOC Command UI     │
                         └────────────┬─────────────┘
                                      │ HTTP / WebSocket
                         ┌────────────▼─────────────┐
                         │       FastAPI Core       │
                         │ Auth • REST • Telemetry   │
                         └──┬───────┬───────┬───────┘
                            │       │       │
             ┌──────────────┘       │       └──────────────┐
             │                      │                      │
     ┌───────▼──────┐      ┌────────▼────────┐     ┌────────▼────────┐
     │  Detection  │      │   Risk Engine   │     │  ShieldAI Core  │
     │ Rules + ML  │      │  0–100 Posture  │     │ Brief + Copilot │
     └───────┬──────┘      └────────┬────────┘     └────────┬────────┘
             │                      │                       │
             └──────────────┬───────┴───────┬───────────────┘
                            │               │
                   ┌────────▼──────┐ ┌──────▼─────────┐
                   │  SQLAlchemy   │ │ SQLite / PostgreSQL │
                   └───────────────┘ └────────────────┘
```

---

## `QUICK DEPLOYMENT`

### Option 01 — Docker Platform

```powershell
cd "d:\New folder"
docker compose up --build
```

| Service | Address |
|---|---|
| SOC Command Center | http://localhost:3000 |
| Backend API | http://localhost:8000 |
| API Documentation | http://localhost:8000/docs |

To stop the platform:

```powershell
docker compose down
```

---

### Option 02 — Windows Local Runtime

#### Initialize the backend

```powershell
cd "d:\New folder\backend"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8080 --reload
```

#### Launch the frontend

Open a second terminal:

```powershell
cd "d:\New folder\frontend"
npm install
npm run dev
```

| Service | Address |
|---|---|
| SOC Command Center | http://127.0.0.1:5173 |
| Backend API | http://127.0.0.1:8080 |
| API Documentation | http://127.0.0.1:8080/docs |

> The local frontend proxies `/api` requests to port `8080`.

---

## `INITIAL ACCESS`

The database seed provides demo accounts for evaluation:

| Role | Username | Password |
|---|---|---|
| Administrator | `admin` | `Admin@12345` |
| Analyst | `analyst` | `Analyst@12345` |

Change these credentials before any real-world deployment.

---

## `OPTIONAL AI CONFIGURATION`

ShieldPulse AI has a built-in local analyst and can operate without external APIs.
Cloud inference can be enabled by exporting API keys:

**PowerShell**

```powershell
$env:OPENAI_API_KEY="your-openai-key"
$env:GEMINI_API_KEY="your-gemini-key"
```

The platform automatically prefers configured cloud providers and remains available
through the zero-dependency local intelligence engine if an external service is unavailable.

---

## `LIVE LOG COLLECTION`

Run the autonomous collector after starting the backend:

```powershell
cd "d:\New folder\backend"
.\.venv\Scripts\python.exe log_collector.py --url http://127.0.0.1:8080
```

The collector separates live host telemetry from simulated demo events.
Only scan systems and assets that you own or are explicitly authorized to assess.

---

## `VERIFICATION`

Run the focused backend verification suite:

```powershell
cd "d:\New folder\backend"
.\.venv\Scripts\python.exe verify_full_platform.py
```

For Docker health checks:

```powershell
docker compose ps
curl http://localhost:8000/api/health
```

---

## `PROJECT STRUCTURE`

```text
d:\New folder\
├── backend\
│   ├── app\
│   │   ├── ai_analyst.py         # ShieldAI copilot and executive intelligence
│   │   ├── auth.py               # JWT and role authorization
│   │   ├── detection_engine.py   # Threat correlation rules
│   │   ├── ml_anomaly.py         # Isolation Forest anomaly detector
│   │   ├── risk_engine.py        # Risk scoring and remediation priority
│   │   ├── scanner.py            # Network and NVD integrations
│   │   ├── reports.py            # PDF and structured exports
│   │   └── main.py               # FastAPI routes and WebSocket telemetry
│   ├── log_collector.py          # Live host log shipper
│   ├── Dockerfile
│   └── requirements.txt
├── frontend\
│   ├── src\
│   │   ├── components\           # SOC dashboard modules
│   │   ├── App.jsx               # Application shell
│   │   └── styles.css            # Cyber command interface
│   ├── Dockerfile
│   └── nginx.conf
├── docker-compose.yml
├── EXECUTION_GUIDE.md
└── README.md
```

---

## `SECURITY NOTICE`

ShieldPulse AI includes network scanning and security-monitoring functionality.
Use it only against systems that you own or have written authorization to test.

For production environments:

- Replace seeded credentials and development database passwords
- Restrict CORS, API exposure, and network ports
- Store secrets in an external secret manager
- Enable TLS, secure logging, backups, and monitoring
- Review retention policies and audit requirements
- Test detection rules before enabling autonomous response

---

<div align="center">

### ShieldPulse AI

**One interface. Complete visibility. Faster decisions.**

</div>
