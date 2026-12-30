import React, { useState } from "react";
import { Sparkles, Zap, CheckCircle, RotateCcw } from "lucide-react";
import { api } from "../api";

export default function EventsTab({ events, onReload }) {
  const [severityFilter, setSeverityFilter] = useState("all");
  const [triage, setTriage] = useState(null);
  const [loadingTriage, setLoadingTriage] = useState(false);

  const filtered = events.filter((e) => severityFilter === "all" || e.severity === severityFilter);

  const handleAck = async (id) => {
    await api.toggleAckEvent(id);
    onReload();
  };

  const handleSimulate = async () => {
    await api.simulateEvent();
    onReload();
  };

  const handleAiTriage = async () => {
    setLoadingTriage(true);
    try {
      const res = await api.runAiTriage();
      setTriage(res);
    } finally {
      setLoadingTriage(false);
    }
  };

  return (
    <div>
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-header">
          <div className="card-title">Security Event & Log Monitoring ({filtered.length})</div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button className="btn" onClick={handleSimulate}>
              <Zap size={14} color="#facc15" /> Simulate Live Event
            </button>
            <button className="btn btn-primary" onClick={handleAiTriage} disabled={loadingTriage}>
              <Sparkles size={14} /> {loadingTriage ? "Triaging..." : "AI Anomaly Triage"}
            </button>
          </div>
        </div>

        {triage && (
          <div className="ai-banner" style={{ marginBottom: 16 }}>
            <div style={{ fontWeight: 600, color: "#38bdf8", marginBottom: 6 }}>
              AI Log Correlation & Triage ({triage.unacknowledged_count} unacknowledged alerts)
            </div>
            <ul style={{ paddingLeft: 18, fontSize: 13, marginBottom: 8 }}>
              {triage.findings.map((f, i) => (
                <li key={i}>{f}</li>
              ))}
            </ul>
            <div style={{ fontSize: 12.5, color: "#cbd5e1" }}>
              <strong>Recommended Action:</strong> {triage.recommended_action}
            </div>
          </div>
        )}

        <div className="filters-row">
          <select className="select" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Severity</th>
                <th>Type</th>
                <th>Source IP</th>
                <th>Target</th>
                <th>Details</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((ev) => (
                <tr key={ev.id} style={{ opacity: ev.acknowledged ? 0.6 : 1 }}>
                  <td style={{ whiteSpace: "nowrap", fontSize: 12, color: "#94a3b8" }}>
                    {new Date(ev.timestamp).toLocaleString()}
                  </td>
                  <td>
                    <span className={`badge badge-${ev.severity}`}>{ev.severity}</span>
                  </td>
                  <td style={{ textTransform: "capitalize" }}>{ev.event_type.replace("_", " ")}</td>
                  <td><code>{ev.source_ip}</code></td>
                  <td>{ev.asset_name || ev.target}</td>
                  <td style={{ maxWidth: 340 }}>{ev.message}</td>
                  <td>
                    <button className="btn btn-sm" onClick={() => handleAck(ev.id)}>
                      {ev.acknowledged ? (
                        <><RotateCcw size={12} /> Reopen</>
                      ) : (
                        <><CheckCircle size={12} color="#4ade80" /> Acknowledge</>
                      )}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

