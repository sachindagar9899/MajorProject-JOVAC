import React, { useEffect, useState } from "react";
import { Download, Printer, FileText } from "lucide-react";
import { api } from "../api";

export default function ReportsTab() {
  const [report, setReport] = useState(null);

  useEffect(() => {
    api.getReportSummary().then(setReport).catch(console.error);
  }, []);

  if (!report) return <div className="card">Generating executive report...</div>;

  const { organization_posture: p, inventory_summary: inv, vulnerability_summary: vs, monitoring_summary: ms, top_remediation_priorities } = report;

  return (
    <div>
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-header">
          <div className="card-title">
            <FileText size={18} color="#38bdf8" />
            Executive Security Posture & Compliance Report
          </div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <a className="btn btn-primary" href={api.exportPdfUrl()} download="ShieldPulse_Executive_Report.pdf">
              <Download size={14} /> Download Official PDF Report
            </a>
            <a className="btn" href={api.exportCsvUrl()} download>
              <Download size={14} /> Export Vulnerabilities CSV
            </a>
            <a className="btn" href={api.exportJsonUrl()} download="shieldpulse_report.json">
              <Download size={14} /> Export Full JSON
            </a>
            <button className="btn" onClick={() => window.print()}>
              <Printer size={14} /> Print View
            </button>
          </div>
        </div>

        <p style={{ fontSize: 12, color: "#94a3b8", marginBottom: 16 }}>
          Generated: {new Date(report.generated_at).toLocaleString()} | Target: Internal Small Business Operations
        </p>

        <div className="grid-kpis">
          <div className="card" style={{ background: "#0b1120" }}>
            <div className="kpi-label">Posture Score</div>
            <div className="kpi-value">{p.overall_score} / 100</div>
            <div className="kpi-sub">Risk Level: {p.risk_level} (Grade {p.posture_grade})</div>
          </div>
          <div className="card" style={{ background: "#0b1120" }}>
            <div className="kpi-label">Assets Covered</div>
            <div className="kpi-value">{inv.total_assets}</div>
            <div className="kpi-sub">{inv.critical_assets} critical business assets</div>
          </div>
          <div className="card" style={{ background: "#0b1120" }}>
            <div className="kpi-label">Open Findings</div>
            <div className="kpi-value">
              {(vs.open_by_severity.critical || 0) + (vs.open_by_severity.high || 0) + (vs.open_by_severity.medium || 0) + (vs.open_by_severity.low || 0)}
            </div>
            <div className="kpi-sub">{vs.by_status.mitigated} mitigated to date</div>
          </div>
          <div className="card" style={{ background: "#0b1120" }}>
            <div className="kpi-label">Correlated Threats & Anomalies</div>
            <div className="kpi-value">{ms.correlated_threats + ms.ml_anomalies}</div>
            <div className="kpi-sub">{ms.unacknowledged_alerts} active telemetry alerts</div>
          </div>
        </div>

        <h3 style={{ fontSize: 15, marginBottom: 10 }}>Prioritized Remediation Roadmap</h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>CVE</th>
                <th>Asset</th>
                <th>Severity</th>
                <th>Recommended Remediation</th>
              </tr>
            </thead>
            <tbody>
              {top_remediation_priorities.map((item, idx) => (
                <tr key={item.vuln_id}>
                  <td>{idx + 1}</td>
                  <td><strong>{item.cve_id}</strong></td>
                  <td>{item.asset_name}</td>
                  <td><span className={`badge badge-${item.severity}`}>{item.severity}</span></td>
                  <td>{item.remediation_steps || "Apply vendor security update."}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
