import React from "react";
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  ArcElement,
  Tooltip,
  Legend,
  Filler,
} from "chart.js";
import { Line, Doughnut, Bar } from "react-chartjs-2";
import { Sparkles, ShieldAlert, Server, Activity, CheckCircle2, ArrowRight } from "lucide-react";

ChartJS.register(
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  ArcElement,
  Tooltip,
  Legend,
  Filler
);

function scoreColor(score) {
  if (score >= 75) return "#ef4444";
  if (score >= 50) return "#f97316";
  if (score >= 25) return "#eab308";
  return "#22c55e";
}

export default function OverviewTab({ dashboard, aiBrief, onNavigate, onRefreshAiBrief, loadingBrief }) {
  if (!dashboard) return <div className="card">Loading security posture...</div>;

  const { risk, kpis, vulnerability_breakdown, event_breakdown, risk_trend, remediation_priorities } = dashboard;

  const trendData = {
    labels: risk_trend.map((t) => t.date),
    datasets: [
      {
        label: "Overall Risk Score",
        data: risk_trend.map((t) => t.overall_score),
        borderColor: "#38bdf8",
        backgroundColor: "rgba(56, 189, 248, 0.14)",
        fill: true,
        tension: 0.35,
        pointRadius: 3,
      },
      {
        label: "Vulnerability Risk",
        data: risk_trend.map((t) => t.vuln_risk),
        borderColor: "#f97316",
        borderDash: [5, 4],
        tension: 0.35,
        pointRadius: 0,
      },
    ],
  };

  const trendOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { labels: { color: "#94a3b8", font: { size: 11 } } },
    },
    scales: {
      x: { ticks: { color: "#94a3b8", font: { size: 11 } }, grid: { color: "rgba(38,50,72,0.4)" } },
      y: { min: 0, max: 100, ticks: { color: "#94a3b8", font: { size: 11 } }, grid: { color: "rgba(38,50,72,0.4)" } },
    },
  };

  const vulnData = {
    labels: ["Critical", "High", "Medium", "Low"],
    datasets: [
      {
        data: [
          vulnerability_breakdown.critical || 0,
          vulnerability_breakdown.high || 0,
          vulnerability_breakdown.medium || 0,
          vulnerability_breakdown.low || 0,
        ],
        backgroundColor: ["#ef4444", "#f97316", "#eab308", "#22c55e"],
        borderWidth: 0,
      },
    ],
  };

  const eventLabels = Object.keys(event_breakdown || {});
  const eventData = {
    labels: eventLabels.map((l) => l.replace("_", " ")),
    datasets: [
      {
        label: "Events",
        data: eventLabels.map((l) => event_breakdown[l]),
        backgroundColor: "#6366f1",
        borderRadius: 6,
      },
    ],
  };

  return (
    <div>
      {/* KPI Cards */}
      <div className="grid-kpis">
        <div className="card">
          <div className="kpi-label">Overall Risk Score</div>
          <div className="kpi-value" style={{ color: scoreColor(risk.overall_score) }}>
            {risk.overall_score}
            <span style={{ fontSize: 14, color: "#94a3b8" }}>/ 100</span>
          </div>
          <div className="kpi-sub">
            Level: <strong>{risk.risk_level}</strong> · Grade <strong>{risk.posture_grade}</strong>
          </div>
        </div>

        <div className="card">
          <div className="kpi-label">Monitored Assets</div>
          <div className="kpi-value">
            <Server size={22} color="#38bdf8" />
            {kpis.total_assets}
          </div>
          <div className="kpi-sub">{kpis.online_assets} currently online</div>
        </div>

        <div className="card">
          <div className="kpi-label">Open Vulnerabilities</div>
          <div className="kpi-value" style={{ color: "#fb923c" }}>
            <ShieldAlert size={22} />
            {kpis.open_vulnerabilities}
          </div>
          <div className="kpi-sub">{kpis.critical_vulnerabilities} critical severity</div>
        </div>

        <div className="card">
          <div className="kpi-label">Active Security Alerts</div>
          <div className="kpi-value" style={{ color: "#f87171" }}>
            <Activity size={22} />
            {kpis.unacknowledged_events}
          </div>
          <div className="kpi-sub">{kpis.mitigated_vulnerabilities} vulns mitigated</div>
        </div>
      </div>

      {/* AI Executive Brief */}
      <div className="ai-banner">
        <div className="card-header" style={{ marginBottom: 8 }}>
          <div className="card-title" style={{ color: "#38bdf8" }}>
            <Sparkles size={18} />
            AI Executive Security Brief
            {aiBrief?.provider && (
              <span className="badge badge-info" style={{ marginLeft: 6 }}>
                {aiBrief.provider}
              </span>
            )}
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <button className="btn btn-sm" onClick={onRefreshAiBrief} disabled={loadingBrief}>
              {loadingBrief ? "Analyzing..." : "Refresh AI Brief"}
            </button>
            <button className="btn btn-sm btn-primary" onClick={() => onNavigate("ai")}>
              Ask ShieldAI <ArrowRight size={14} />
            </button>
          </div>
        </div>
        {aiBrief ? (
          <div>
            <p style={{ fontSize: 13.5, color: "#e2e8f0", marginBottom: 10 }}>{aiBrief.summary}</p>
            {aiBrief.top_actions?.length > 0 && (
              <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                {aiBrief.top_actions.map((act, idx) => (
                  <span
                    key={idx}
                    style={{
                      fontSize: 12,
                      background: "rgba(15,23,42,0.7)",
                      border: "1px solid rgba(56,189,248,0.25)",
                      padding: "5px 10px",
                      borderRadius: 8,
                    }}
                  >
                    <CheckCircle2 size={12} style={{ marginRight: 5, verticalAlign: "middle", color: "#38bdf8" }} />
                    {act}
                  </span>
                ))}
              </div>
            )}
          </div>
        ) : (
          <p style={{ fontSize: 13, color: "#94a3b8" }}>Generating AI posture brief...</p>
        )}
      </div>

      {/* Charts Row */}
      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <div className="card-title">14-Day Security Risk Trend</div>
          </div>
          <div style={{ height: 240 }}>
            <Line data={trendData} options={trendOptions} />
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <div className="card-title">Open Vulnerabilities by Severity</div>
          </div>
          <div style={{ height: 240, display: "flex", justifyContent: "center" }}>
            <Doughnut
              data={vulnData}
              options={{
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { position: "bottom", labels: { color: "#cbd5e1", font: { size: 11 } } } },
              }}
            />
          </div>
        </div>
      </div>

      {/* Priorities & Event Breakdown */}
      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <div className="card-title">Top Remediation Priorities</div>
            <button className="btn btn-sm" onClick={() => onNavigate("vulns")}>
              View All
            </button>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>CVE</th>
                  <th>Asset</th>
                  <th>Severity</th>
                  <th>Priority</th>
                  <th>Est. Risk Drop</th>
                </tr>
              </thead>
              <tbody>
                {remediation_priorities.map((p) => (
                  <tr key={p.vuln_id}>
                    <td>
                      <strong>{p.cve_id}</strong>
                      <div style={{ fontSize: 11, color: "#94a3b8" }}>{p.title}</div>
                    </td>
                    <td>{p.asset_name}</td>
                    <td>
                      <span className={`badge badge-${p.severity}`}>{p.severity}</span>
                    </td>
                    <td>{p.priority_score}</td>
                    <td style={{ color: "#4ade80", fontWeight: 600 }}>-{p.estimated_risk_reduction} pts</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <div className="card-title">Security Events by Category</div>
          </div>
          <div style={{ height: 250 }}>
            <Bar
              data={eventData}
              options={{
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                  x: { ticks: { color: "#94a3b8", font: { size: 10 } }, grid: { display: false } },
                  y: { ticks: { color: "#94a3b8", stepSize: 1 }, grid: { color: "rgba(38,50,72,0.4)" } },
                },
              }}
            />
          </div>
        </div>
      </div>
    </div>
  );
}

