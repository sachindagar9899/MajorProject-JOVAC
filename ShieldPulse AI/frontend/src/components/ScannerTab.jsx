import React, { useState } from "react";
import { Radar, Play, CheckCircle, AlertTriangle, ShieldCheck } from "lucide-react";
import { api } from "../api";

export default function ScannerTab({ assets, onReload }) {
  const [target, setTarget] = useState("127.0.0.1");
  const [selectedAssetId, setSelectedAssetId] = useState("");
  const [scanType, setScanType] = useState("port_service");
  const [loading, setLoading] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [error, setError] = useState("");

  const handleScan = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError("");
    setScanResult(null);
    try {
      const res = await api.runScan(target, scanType, selectedAssetId ? Number(selectedAssetId) : null);
      setScanResult(res);
      onReload();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div>
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-header">
          <div className="card-title">
            <Radar size={18} color="#0ea5e9" />
            Authorized Network & Service Discovery Scanner (Nmap Engine)
          </div>
          <span className="badge badge-info">Safe Subnet Policy Enforced</span>
        </div>

        <p style={{ fontSize: 12.5, color: "#94a3b8", marginBottom: 14 }}>
          Scan authorized private subnet hosts or local services to discover open ports, identify active network daemons, and associate service exposure factors with asset risk calculations.
        </p>

        <form onSubmit={handleScan} className="filters-row" style={{ alignItems: "flex-end" }}>
          <div style={{ flex: 1, minWidth: 180 }}>
            <label style={{ fontSize: 11.5, color: "#94a3b8", display: "block", marginBottom: 4 }}>
              Target IP / Subnet
            </label>
            <input
              className="input"
              style={{ width: "100%" }}
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="127.0.0.1, 192.168.1.15..."
              required
            />
          </div>

          <div style={{ minWidth: 180 }}>
            <label style={{ fontSize: 11.5, color: "#94a3b8", display: "block", marginBottom: 4 }}>
              Associate with Asset (Optional)
            </label>
            <select
              className="select"
              style={{ width: "100%" }}
              value={selectedAssetId}
              onChange={(e) => {
                setSelectedAssetId(e.target.value);
                const match = assets.find((a) => a.id === Number(e.target.value));
                if (match) setTarget(match.ip_address);
              }}
            >
              <option value="">-- No Association --</option>
              {assets.map((a) => (
                <option key={a.id} value={a.id}>{a.name} ({a.ip_address})</option>
              ))}
            </select>
          </div>

          <div style={{ minWidth: 150 }}>
            <label style={{ fontSize: 11.5, color: "#94a3b8", display: "block", marginBottom: 4 }}>
              Scan Profile
            </label>
            <select
              className="select"
              style={{ width: "100%" }}
              value={scanType}
              onChange={(e) => setScanType(e.target.value)}
            >
              <option value="port_service">Port & Service Version</option>
              <option value="quick">Quick Probe</option>
            </select>
          </div>

          <button type="submit" className="btn btn-primary" disabled={loading} style={{ height: 38 }}>
            <Play size={14} /> {loading ? "Scanning Target..." : "Launch Discovery Scan"}
          </button>
        </form>

        {error && (
          <div className="card" style={{ borderColor: "#ef4444", color: "#fca5a5", marginTop: 14 }}>
            <AlertTriangle size={14} style={{ marginRight: 6, verticalAlign: "middle" }} />
            {error}
          </div>
        )}

        {scanResult && (
          <div className="ai-banner" style={{ marginTop: 16 }}>
            <div style={{ fontWeight: 600, color: "#38bdf8", marginBottom: 6 }}>
              Scan Complete for {scanResult.target_spec}
            </div>
            <p style={{ fontSize: 13, marginBottom: 12 }}>{scanResult.summary}</p>

            <h4 style={{ fontSize: 13, marginBottom: 8 }}>Discovered Open Ports & Services:</h4>
            {scanResult.open_ports?.length > 0 ? (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Port</th>
                      <th>Protocol</th>
                      <th>State</th>
                      <th>Service Name</th>
                      <th>Fingerprint / Version</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scanResult.open_ports.map((p, idx) => (
                      <tr key={idx}>
                        <td><strong>{p.port}</strong></td>
                        <td><code>{p.protocol}</code></td>
                        <td><span className="badge badge-low">{p.state}</span></td>
                        <td>{p.service}</td>
                        <td style={{ color: "#94a3b8" }}>{p.version || "detected"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div style={{ fontSize: 12.5, color: "#94a3b8" }}>
                No open TCP ports detected across standard target ranges. Host is filtered or offline.
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
