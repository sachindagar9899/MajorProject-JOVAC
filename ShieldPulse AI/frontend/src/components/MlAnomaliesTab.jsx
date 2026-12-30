import React, { useState } from "react";
import { Cpu, RefreshCw, AlertCircle, CheckCircle2, TrendingUp } from "lucide-react";
import { api } from "../api";

export default function MlAnomaliesTab({ anomalies, onReload }) {
  const [loading, setLoading] = useState(false);
  const [statusMsg, setStatusMsg] = useState("");

  const handleRetrain = async () => {
    setLoading(true);
    setStatusMsg("");
    try {
      const res = await api.trainAndPredictMl();
      setStatusMsg(`ML Pipeline executed: ${res.predictions_generated} host profiles evaluated. ${res.anomalies_flagged} anomalies identified.`);
      onReload();
    } catch (e) {
      setStatusMsg(`Execution failed: ${e.message}`);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div>
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-header">
          <div>
            <div className="card-title">
              <Cpu size={18} color="#38bdf8" />
              Machine Learning Behavioral Anomaly Detection
            </div>
            <div style={{ fontSize: 12, color: "#94a3b8", marginTop: 4 }}>
              Algorithm: <strong>Scikit-Learn Isolation Forest</strong> · Evaluates failed logins, target diversity, high-severity bursts, & traffic frequencies.
            </div>
          </div>
          <button className="btn btn-primary" onClick={handleRetrain} disabled={loading}>
            <RefreshCw size={14} className={loading ? "spin" : ""} />
            {loading ? "Running ML Model..." : "Retrain & Run Prediction"}
          </button>
        </div>

        {statusMsg && (
          <div className="ai-banner" style={{ marginBottom: 16, padding: "10px 14px" }}>
            <TrendingUp size={14} style={{ marginRight: 6, verticalAlign: "middle", color: "#38bdf8" }} />
            {statusMsg}
          </div>
        )}

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Source IP</th>
                <th>Classification</th>
                <th>Anomaly Score</th>
                <th>Features Extracted</th>
                <th>Explainable ML Findings</th>
                <th>Detected At</th>
              </tr>
            </thead>
            <tbody>
              {anomalies.length === 0 ? (
                <tr>
                  <td colSpan="6" style={{ textAlign: "center", color: "#94a3b8", padding: 24 }}>
                    No anomalous source IP behavior recorded yet. Click "Retrain & Run Prediction" to execute the model.
                  </td>
                </tr>
              ) : (
                anomalies.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <strong><code>{a.source_ip}</code></strong>
                    </td>
                    <td>
                      {a.is_anomaly ? (
                        <span className="badge badge-critical">
                          <AlertCircle size={10} style={{ marginRight: 4 }} /> Anomaly
                        </span>
                      ) : (
                        <span className="badge badge-low">
                          <CheckCircle2 size={10} style={{ marginRight: 4 }} /> Normal
                        </span>
                      )}
                    </td>
                    <td>
                      <div className="risk-bar-bg" style={{ width: 60 }}>
                        <div
                          className="risk-bar-fill"
                          style={{
                            width: `${a.anomaly_score}%`,
                            background: a.anomaly_score >= 50 ? "#ef4444" : "#22c55e",
                          }}
                        />
                      </div>
                      <strong>{a.anomaly_score}</strong>
                    </td>
                    <td style={{ fontSize: 11, color: "#94a3b8" }}>
                      Failures: {a.features_used?.failed_login_count || 0} | Targets: {a.features_used?.unique_target_count || 1} | Events: {a.features_used?.event_frequency_per_hr || 0}
                    </td>
                    <td style={{ color: "#e2e8f0", fontSize: 12.5 }}>
                      {a.explanation}
                    </td>
                    <td style={{ fontSize: 11.5, color: "#94a3b8", whiteSpace: "nowrap" }}>
                      {new Date(a.detected_at).toLocaleString()}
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
