# ShieldPulse AI — Complete Execution & Architecture Guide

A comprehensive overview of what was built, where each file is located, how the system operates, and how to run it.

---

## 1. What Was Built (Overview)

**ShieldPulse AI** is a full-stack **Cybersecurity Risk Management Dashboard for Small Businesses**. Small and medium businesses (SMBs) often lack dedicated Security Operations Centers (SOCs) or expensive SIEM platforms. ShieldPulse AI aggregates:
- **Asset Inventory** (servers, databases, network firewalls, cloud infrastructure, endpoints)
- **Vulnerability Tracking** (CVEs, CVSS ratings, status lifecycles)
- **Security Event Monitoring** (log events, intrusion alerts, brute force attempts)
- **Mathematical Risk Scoring Engine** (0–100 risk score, letter grades A–F, asset-weighted impact)
- **Embedded AI Security Analyst & Copilot (ShieldAI)** (executive summaries, anomaly triage, remediation playbooks, interactive Q&A)
- **Reporting & Exporting** (executive summaries, PDF printing, CSV & JSON data export)

---

## 2. Directory Tree & File Inventory ("Where")

```
d:\New folder\
│
├── backend\                               # Python FastAPI backend
│   ├── .venv\                             # Python virtual environment (wheels & binaries)
│   ├── app\
│   │   ├── __init__.py                    # Module indicator
│   │   ├── database.py                    # SQLAlchemy connection & DB session manager (SQLite/PostgreSQL)
│   │   ├── models.py                      # DB tables (Asset, Vulnerability, SecurityEvent, RiskSnapshot)
│   │   ├── schemas.py                     # Pydantic schemas for request/response serialization
│   │   ├── risk_engine.py                 # Core scoring algorithm & remediation priority calculator
│   │   ├── ai_analyst.py                  # ShieldAI copilot, executive brief, anomaly triage & playbooks
│   │   ├── reports.py                     # CSV export & executive summary builder
│   │   ├── seed.py                        # Default dataset (8 assets, 10 CVEs, 8 alerts, 14-day history)
│   │   └── main.py                        # FastAPI application with 25 REST endpoints & CORS
│   ├── Dockerfile                         # Python 3.12 container definition
│   ├── requirements.txt                   # Backend dependencies
│   └── verify_backend.py                  # Automated verification script testing all backend logic
│
├── frontend\                              # React GUI application
│   ├── node_modules\                      # Installed NPM packages
│   ├── src\
│   │   ├── components\
│   │   │   ├── OverviewTab.jsx            # Main dashboard, KPI cards, AI brief banner, Chart.js graphs
│   │   │   ├── AssetsTab.jsx              # Asset inventory management & add modal
│   │   │   ├── VulnerabilitiesTab.jsx     # CVE tracking, status toggles, AI fix playbook modal
│   │   │   ├── EventsTab.jsx              # Live event stream, simulator & AI anomaly triage
│   │   │   ├── AiCopilotTab.jsx           # Interactive chat interface with ShieldAI
│   │   │   └── ReportsTab.jsx             # Executive report view, PDF print, CSV/JSON exports
│   │   ├── api.js                         # Centralized fetch client communicating with backend
│   │   ├── App.jsx                        # Shell layout, tab navigation, global state
│   │   ├── main.jsx                       # React entrypoint
│   │   └── styles.css                     # Dark-mode cybersecurity theme & responsive styling
│   ├── dist\                              # Compiled production bundle
│   ├── index.html                         # HTML template
│   ├── package.json                       # Frontend dependencies (React 18, Chart.js, Lucide)
│   ├── vite.config.js                     # Vite configuration & proxy routes (port 8080)
│   ├── Dockerfile                         # Multi-stage container build with Nginx
│   └── nginx.conf                         # Reverse proxy for Docker deployment
│
├── docker-compose.yml                     # Multi-container orchestration (Postgres + FastAPI + React/Nginx)
├── .env.example                           # Template for optional OpenAI / Gemini API keys
├── README.md                              # High-level overview & quickstart
└── EXECUTION_GUIDE.md                     # Complete architecture, execution & workflow documentation (This file)
```

---

## 3. How the Core Modules Work ("How")

### A. Dynamic Risk Scoring Engine (`backend/app/risk_engine.py`)
- **Asset Risk Formula**:
  $$\text{Asset Risk} = \left(\sum \text{Severity Weight} \times \text{CVSS Factor} \times \text{Status Factor} + \sum \text{Unack Alerts} \times \text{Weight}\right) \times \text{Criticality Multiplier}$$
  - Criticality weights: `critical` = 1.35x, `high` = 1.15x, `medium` = 1.0x, `low` = 0.75x.
  - Offline penalty added if critical asset is unreachable.
- **Organization Posture Score (0–100)**:
  - Weighted blend of Average Asset Risk (45%), Maximum Asset Risk (25%), Vulnerability Risk Index (20%), and Event Alert Index (10%).
  - Converts into letter grades: `<15` = A, `<30` = B, `<50` = C, `<75` = D, `>=75` = F.
- **Automatic Recalculation**:
  - Whenever an asset is added/deleted, a CVE is patched (`open` → `mitigated`), or an alert is acknowledged/simulated, risk scores dynamically recalculate.

### B. Integrated AI Analyst & Copilot (`backend/app/ai_analyst.py`)
- **Zero-Dependency Built-in AI**: Features a custom local inference and risk correlation engine that generates contextual advice even without any external API keys or network connection.
- **Optional Cloud LLM Support**: Seamlessly upgrades to **OpenAI** (e.g. `gpt-4o-mini`) or **Gemini** (e.g. `gemini-2.0-flash`) if `OPENAI_API_KEY` or `GEMINI_API_KEY` is placed in `.env`.
- **Key AI Capabilities**:
  1. *Executive Security Brief*: Summarizes the organization's current threat level, high-risk assets, and top 3 priorities.
  2. *Interactive Copilot (`ShieldAI`)*: Live context-aware chat answering questions like *"What should I fix first?"*, *"Which assets are most at risk?"*, or *"Analyze recent alerts"*.
  3. *AI Anomaly Triage*: Correlates event logs, flags repeat offender IPs, detects brute-force and privilege escalation patterns.
  4. *Remediation Playbooks*: Generates actionable 4-step remediation guides for specific CVEs tailored to the target asset's operating system.

### C. Modern React GUI (`frontend/src/`)
- Dark cyber-command center aesthetic powered by CSS custom properties and responsive flex/grid layouts.
- Interactive visualizations via **Chart.js** & **react-chartjs-2**:
  - 14-day chronological risk score trend line.
  - Doughnut breakdown of open vulnerabilities by severity.
  - Categorical bar chart of event distribution.
- Live modal dialogs for asset registration, vulnerability entry, and AI playbook inspection.
- Filterable and searchable data tables.

---

## 4. Port Configuration Note

On Windows systems, port `8000` is frequently reserved by system network services (`WinError 10013`). Therefore, the application is pre-configured to run on:
- **Backend API**: Port **`8080`** (`http://127.0.0.1:8080`)
- **Frontend GUI**: Port **`5173`** (`http://127.0.0.1:5173`)
*(Vite proxies `/api/*` directly to `http://127.0.0.1:8080`)*.

---

## 5. Execution Steps ("How to Run")

### Step 1: Open Two Separate PowerShell Windows

#### Terminal 1 — Start the Backend Server:
```powershell
cd "d:\New folder\backend"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8080
```
*Expected log output:*
```
INFO:     Uvicorn running on http://127.0.0.1:8080 (Press CTRL+C to quit)
INFO:     Application startup complete.
```

#### Terminal 2 — Start the Frontend GUI:
```powershell
cd "d:\New folder\frontend"
npm run dev
```
*Expected log output:*
```
  VITE v6.4.6  ready in 300 ms

  ➜  Local:   http://localhost:5173/
```

### Step 2: Access the Application
Open your web browser and navigate to:
**[http://localhost:5173](http://localhost:5173)**

---

## 6. Verification and Smoke Testing

An automated verification script is available in the backend:
```powershell
cd "d:\New folder\backend"
.\.venv\Scripts\python.exe verify_backend.py
```
This tests database initialization, automatic demo data seeding, the risk computation algorithm, event simulation, the 4 AI endpoints, and CSV report export.

---

## 7. Alternative: Running via Docker Compose

If Docker Desktop is installed and running on your system:
```powershell
cd "d:\New folder"
docker compose up --build
```
Then visit **`http://localhost:3000`** in your browser. This spins up PostgreSQL 16, the FastAPI backend, and an Nginx container serving the compiled React frontend.
