import React, { useEffect, useState, useCallback, useRef } from "react";
import {
  Shield,
  LayoutDashboard,
  Server,
  Bug,
  Activity,
  ShieldAlert,
  Cpu,
  Radar,
  LifeBuoy,
  Sparkles,
  FileBarChart2,
  RefreshCw,
  Radio,
} from "lucide-react";
import { api } from "./api";
import OverviewTab from "./components/OverviewTab";
import AssetsTab from "./components/AssetsTab";
import VulnerabilitiesTab from "./components/VulnerabilitiesTab";
import EventsTab from "./components/EventsTab";
import ThreatsTab from "./components/ThreatsTab";
import MlAnomaliesTab from "./components/MlAnomaliesTab";
import ScannerTab from "./components/ScannerTab";
import IncidentsTab from "./components/IncidentsTab";
import AiCopilotTab from "./components/AiCopilotTab";
import ReportsTab from "./components/ReportsTab";

const NAV_ITEMS = [
  { id: "overview", label: "Dashboard", icon: LayoutDashboard },
  { id: "assets", label: "Asset Inventory", icon: Server },
  { id: "vulns", label: "Vulnerabilities", icon: Bug },
  { id: "events", label: "Event Monitoring", icon: Activity },
  { id: "threats", label: "Threat Detection", icon: ShieldAlert },
  { id: "ml", label: "ML Anomalies", icon: Cpu },
  { id: "scanner", label: "Network Scanner", icon: Radar },
  { id: "incidents", label: "Incidents", icon: LifeBuoy },
  { id: "ai", label: "AI Security Copilot", icon: Sparkles },
  { id: "reports", label: "Reports & Export", icon: FileBarChart2 },
];

export default function App() {
  const [tab, setTab] = useState("overview");
  const [dashboard, setDashboard] = useState(null);
  const [assets, setAssets] = useState([]);
  const [vulns, setVulns] = useState([]);
  const [events, setEvents] = useState([]);
  const [threats, setThreats] = useState([]);
  const [anomalies, setAnomalies] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [aiBrief, setAiBrief] = useState(null);
  const [loadingBrief, setLoadingBrief] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [error, setError] = useState("");

  const wsRef = useRef(null);

  const loadAll = useCallback(async () => {
    try {
      setError("");
      const [d, a, v, e, t, an, inc] = await Promise.all([
        api.getDashboard(),
        api.getAssets(),
        api.getVulnerabilities(),
        api.getEvents(),
        api.getThreats(),
        api.getMlAnomalies(),
        api.getIncidents(),
      ]);
      setDashboard(d);
      setAssets(a);
      setVulns(v);
      setEvents(e);
      setThreats(t);
      setAnomalies(an);
      setIncidents(inc);
    } catch (err) {
      setError("Unable to connect to backend API. Ensure FastAPI is running on port 8080.");
    }
  }, []);

  const loadAiBrief = useCallback(async () => {
    setLoadingBrief(true);
    try {
      const brief = await api.getAiBrief();
      setAiBrief(brief);
    } catch {
      // Gracefully handled
    } finally {
      setLoadingBrief(false);
    }
  }, []);

  // Connect WebSocket for live telemetry streaming
  useEffect(() => {
    const wsUrl = `ws://${window.location.hostname}:8080/ws/telemetry`;
    const socket = new WebSocket(wsUrl);
    wsRef.current = socket;

    socket.onopen = () => {
      setWsConnected(true);
    };

    socket.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === "NEW_SECURITY_EVENT" || msg.type === "BATCH_LOGS_INGESTED") {
          loadAll();
        }
      } catch {}
    };

    socket.onclose = () => {
      setWsConnected(false);
    };

    return () => {
      socket.close();
    };
  }, [loadAll]);

  useEffect(() => {
    loadAll();
    loadAiBrief();
  }, [loadAll, loadAiBrief]);

  const handleRecalculate = async () => {
    await api.recalculateRisk();
    await loadAll();
    await loadAiBrief();
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={20} />
          </div>
          <div>
            <h1>ShieldPulse AI</h1>
            <span>Enterprise SOC Platform</span>
          </div>
        </div>

        <nav className="nav-list">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                className={`nav-item ${tab === item.id ? "active" : ""}`}
                onClick={() => setTab(item.id)}
              >
                <Icon size={16} />
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
            <span style={{ color: "#94a3b8", fontSize: 11 }}>SOC Telemetry</span>
            <span style={{ fontSize: 11, color: wsConnected ? "#4ade80" : "#f87171", display: "flex", alignItems: "center", gap: 4 }}>
              <Radio size={10} className={wsConnected ? "pulse" : ""} />
              {wsConnected ? "Live" : "Offline"}
            </span>
          </div>
          {dashboard ? (
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <strong style={{ fontSize: 16 }}>{dashboard.risk.overall_score}/100</strong>
              <span className={`badge badge-${dashboard.risk.risk_level.toLowerCase() === "moderate" ? "medium" : dashboard.risk.risk_level.toLowerCase()}`}>
                Grade {dashboard.risk.posture_grade}
              </span>
            </div>
          ) : (
            <span>Loading...</span>
          )}
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div>
            <h2>{NAV_ITEMS.find((n) => n.id === tab)?.label}</h2>
            <p>Unified enterprise risk assessment, anomaly detection & response</p>
          </div>
          <div className="topbar-actions">
            <button className="btn" onClick={handleRecalculate}>
              <RefreshCw size={14} /> Recalculate Risk
            </button>
          </div>
        </header>

        {error && (
          <div className="card" style={{ borderColor: "#ef4444", color: "#fca5a5", marginBottom: 16 }}>
            {error}
          </div>
        )}

        {tab === "overview" && (
          <OverviewTab
            dashboard={dashboard}
            aiBrief={aiBrief}
            loadingBrief={loadingBrief}
            onRefreshAiBrief={loadAiBrief}
            onNavigate={setTab}
          />
        )}
        {tab === "assets" && <AssetsTab assets={assets} onReload={loadAll} />}
        {tab === "vulns" && <VulnerabilitiesTab vulns={vulns} assets={assets} onReload={loadAll} />}
        {tab === "events" && <EventsTab events={events} onReload={loadAll} />}
        {tab === "threats" && <ThreatsTab threats={threats} onReload={loadAll} />}
        {tab === "ml" && <MlAnomaliesTab anomalies={anomalies} onReload={loadAll} />}
        {tab === "scanner" && <ScannerTab assets={assets} onReload={loadAll} />}
        {tab === "incidents" && <IncidentsTab incidents={incidents} onReload={loadAll} />}
        {tab === "ai" && <AiCopilotTab />}
        {tab === "reports" && <ReportsTab />}
      </main>
    </div>
  );
}
