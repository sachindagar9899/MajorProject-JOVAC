# ShieldPulse AI – Cybersecurity Risk Monitoring Platform

An AI-powered cybersecurity risk monitoring and management platform designed for small businesses. ShieldPulse AI provides centralized visibility into security posture, asset inventory, vulnerabilities, security events, and potential threats through an interactive dashboard.

**Technologies:** Python, FastAPI, React, PostgreSQL, SQLite, Chart.js, Docker, Machine Learning, REST APIs, WebSockets.

## Key Features

- **Security Overview Dashboard:** Displays an overall risk score (0–100), security posture grade (A–F), risk trends, vulnerability severity distribution, event analytics, AI-generated executive briefs, and remediation priorities.

- **Asset Inventory Management:** Monitors servers, databases, workstations, cloud gateways, and network devices with individual risk scores, criticality levels, and asset management capabilities.

- **Vulnerability Management:** Tracks CVEs, CVSS scores, vulnerability severity, and remediation progress through workflows such as Open, In Progress, and Mitigated.

- **Real-Time Event Monitoring:** Provides live security event monitoring, severity-based filtering, alert acknowledgement, event simulation, and AI-powered anomaly triage.

- **AI Security Copilot (ShieldAI):** An intelligent security assistant that analyzes available assets, vulnerabilities, and security events to provide contextual security insights and recommendations. Supports a built-in local AI Risk Engine and optional OpenAI/Gemini API integration.

- **AI-Powered Security Analysis:** Generates vulnerability remediation playbooks, analyzes suspicious activity, and provides actionable security recommendations.

- **Reports and Data Export:** Generates executive security posture reports and supports printable PDF views along with CSV and JSON data exports.

## Technology Stack

- **Backend:** Python, FastAPI
- **Frontend:** React.js, Vite, Chart.js
- **Database:** PostgreSQL, SQLite
- **AI/ML:** Machine Learning, AI Security Engine, OpenAI API, Gemini API
- **Communication:** REST API, WebSockets
- **Deployment:** Docker, Docker Compose, Nginx

## Project Structure

```text
ShieldPulse AI/
├── backend/
│   ├── app/
│   ├── requirements.txt
│   └── main.py
├── frontend/
│   ├── src/
│   ├── package.json
│   └── vite.config.js
├── docker-compose.yml
└── README.md
```

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/sachindagar9899/MajorProject-JOVAC.git
cd MajorProject-JOVAC
```

### 2. Backend Setup

```bash
cd "ShieldPulse AI/backend"
python -m venv .venv
```

**Windows:**

```bash
.venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Start the backend server:

```bash
uvicorn app.main:app --reload --port 8080
```

### 3. Frontend Setup

Open a new terminal:

```bash
cd "ShieldPulse AI/frontend"
npm install
npm run dev
```

Open the application in your browser:

`http://localhost:5173`

### 4. Docker Deployment

From the project root directory, run:

```bash
docker compose up --build
```

Access the application:

`http://localhost:3000`

## Environment Configuration

Optional external AI integration can be configured using environment variables:

```env
OPENAI_API_KEY=your_openai_api_key_here
GEMINI_API_KEY=your_gemini_api_key_here
```

Never commit actual API keys or sensitive credentials to the repository.

## Project Objective

The primary objective of ShieldPulse AI is to simplify cybersecurity monitoring for small businesses by combining asset visibility, vulnerability management, real-time security monitoring, and AI-assisted risk analysis into a centralized platform.

**ShieldPulse AI – Making Cybersecurity Monitoring Smarter and More Accessible.**
