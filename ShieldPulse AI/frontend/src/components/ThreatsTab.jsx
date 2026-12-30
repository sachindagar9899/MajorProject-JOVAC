import React, { useState } from "react";
import { ShieldAlert, RefreshCw, AlertTriangle, CheckCircle, Info } from "lucide-react";
import { api } from "../api";

export default function ThreatsTab({ threats, onReload }) {
  const [loading, setLoading] = useState(false);
  const [msg, setMsg] = useState("");

  const handleEvaluate = async () => {
    setLoading(true);
    setMsg("");
    try {
      const res = await api.evaluateThreats();
      setMsg(`Detection Engine evaluated rules. Alerts generated: ${res.generated_alerts}`);
      onReload();
    } catch (e) {
      setMsg(`Evaluation failed: ${e.message}`);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div>
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-header">
          <div className="card-title">
            <ShieldAlert size={18} color="#f97316" />
            Correlated Threat Detection Engine ({threats.length})
          </div>
          <button className="btn btn-primary" onClick={handleEvaluate} disabled={loading}>
            <RefreshCw size={14} className={loading ? "spin" : ""} />
            {loading ? "Evaluating Rules..." : "Run Detection Correlation"}
          </button>
        </div>

        {msg && (
          <div className="ai-banner" style={{ marginBottom: 16, padding: "10px 14px" }}>
            <Info size={14} style={{ marginRight: 6, verticalAlign: "middle" }} />
            {msg}
          </div>
        )}

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Rule ID</th>
                <th>Threat Title & Explanation</th>
                <th>Severity</th>
                <th>Source IP</th>
                <th>Target</th>
                <th>Confidence</th>
                <th>Mitigation Recommendation</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {threats.length === 0 ? (
                <tr>
                  <td colSpan="8" style={{ textAlign: "center", color: "#94a3b8", padding: 24 }}>
                    No active threat alerts detected. Normal operational threshold.
                  </td>
                </tr>
              ) : (
                threats.map((t) => (
                  <tr key={t.id}>
                    <td>
                      <code>{t.rule_id}</code>
                    </td>
                    <td>
                      <strong>{t.title}</strong>
                      <div style={{ fontSize: 11.5, color: "#94a3b8", marginTop: 2 }}>
                        {t.description}
                      </div>
                    </td>
                    <td>
                      <span className={`badge badge-${t.severity}`}>{t.severity}</span>
                    </td>
                    <td><code>{t.source_ip}</code></td>
                    <td>{t.target}</td>
                    <td>
                      <strong>{Math.round(t.confidence_score * 100)}%</strong>
                    </td>
                    <td style={{ fontSize: 12, color: "#e2e8f0", maxWidth: 260 }}>
                      {t.mitigation_guidance}
                    </td>
                    <td>
                      <span className="badge badge-high">{t.status}</span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
