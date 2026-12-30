import React, { useState } from "react";
import { Plus, Sparkles, Search } from "lucide-react";
import { api } from "../api";

export default function VulnerabilitiesTab({ vulns, assets, onReload }) {
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [showModal, setShowModal] = useState(false);
  const [playbook, setPlaybook] = useState(null);
  const [loadingPlaybook, setLoadingPlaybook] = useState(false);

  const [form, setForm] = useState({
    asset_id: assets[0]?.id || 1,
    cve_id: "",
    title: "",
    description: "",
    severity: "high",
    cvss_score: 7.5,
    status: "open",
    remediation_steps: "",
  });

  const filtered = vulns.filter((v) => {
    const matchSev = severityFilter === "all" || v.severity === severityFilter;
    const matchStatus = statusFilter === "all" || v.status === statusFilter;
    const q = search.toLowerCase();
    const matchQ = !q || v.cve_id.toLowerCase().includes(q) || v.title.toLowerCase().includes(q);
    return matchSev && matchStatus && matchQ;
  });

  const handleStatusChange = async (id, status) => {
    await api.updateVulnerability(id, { status });
    onReload();
  };

  const handleCreate = async (e) => {
    e.preventDefault();
    await api.createVulnerability({
      ...form,
      asset_id: Number(form.asset_id),
      cvss_score: Number(form.cvss_score),
    });
    setShowModal(false);
    onReload();
  };

  const openPlaybook = async (vulnId) => {
    setLoadingPlaybook(true);
    setPlaybook({ loading: true });
    try {
      const res = await api.getAiPlaybook(vulnId);
      setPlaybook(res);
    } finally {
      setLoadingPlaybook(false);
    }
  };

  return (
    <div className="card">
      <div className="card-header">
        <div className="card-title">Vulnerability Tracking ({filtered.length})</div>
        <button
          className="btn btn-primary"
          onClick={() => {
            setForm((f) => ({ ...f, asset_id: assets[0]?.id || 1 }));
            setShowModal(true);
          }}
        >
          <Plus size={15} /> Log Vulnerability
        </button>
      </div>

      <div className="filters-row">
        <div style={{ position: "relative", flex: 1, minWidth: 220 }}>
          <Search size={14} style={{ position: "absolute", left: 10, top: 11, color: "#94a3b8" }} />
          <input
            className="input"
            style={{ width: "100%", paddingLeft: 30 }}
            placeholder="Search CVE or vulnerability title..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <select className="select" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select className="select" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
          <option value="all">All Statuses</option>
          <option value="open">Open</option>
          <option value="in_progress">In Progress</option>
          <option value="mitigated">Mitigated</option>
        </select>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>CVE & Title</th>
              <th>Affected Asset</th>
              <th>Severity</th>
              <th>CVSS</th>
              <th>Status</th>
              <th>AI Remediation</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((v) => (
              <tr key={v.id}>
                <td>
                  <strong>{v.cve_id}</strong>
                  <div style={{ fontSize: 12, color: "#cbd5e1" }}>{v.title}</div>
                </td>
                <td>
                  {v.asset_name}
                  <div style={{ fontSize: 11, color: "#94a3b8", textTransform: "capitalize" }}>
                    {v.asset_criticality} criticality
                  </div>
                </td>
                <td>
                  <span className={`badge badge-${v.severity}`}>{v.severity}</span>
                </td>
                <td>
                  <strong>{v.cvss_score}</strong>
                </td>
                <td>
                  <select
                    className="select"
                    style={{ padding: "5px 8px", fontSize: 12 }}
                    value={v.status}
                    onChange={(e) => handleStatusChange(v.id, e.target.value)}
                  >
                    <option value="open">Open</option>
                    <option value="in_progress">In Progress</option>
                    <option value="mitigated">Mitigated</option>
                    <option value="accepted">Accepted</option>
                  </select>
                </td>
                <td>
                  <button className="btn btn-sm" onClick={() => openPlaybook(v.id)}>
                    <Sparkles size={13} color="#38bdf8" /> AI Fix Plan
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {showModal && (
        <div className="modal-backdrop">
          <div className="modal">
            <div className="card-header">
              <div className="card-title">Log New Vulnerability</div>
              <button className="btn btn-sm" onClick={() => setShowModal(false)}>Close</button>
            </div>
            <form className="form-grid" onSubmit={handleCreate}>
              <div className="form-group">
                <label>Target Asset</label>
                <select className="select" value={form.asset_id} onChange={(e) => setForm({ ...form, asset_id: e.target.value })}>
                  {assets.map((a) => (
                    <option key={a.id} value={a.id}>{a.name} ({a.ip_address})</option>
                  ))}
                </select>
              </div>
              <div className="form-group">
                <label>CVE ID</label>
                <input className="input" required value={form.cve_id} onChange={(e) => setForm({ ...form, cve_id: e.target.value })} placeholder="CVE-2024-XXXX" />
              </div>
              <div className="form-group">
                <label>Title</label>
                <input className="input" required value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} placeholder="Short vulnerability summary" />
              </div>
              <div className="form-group">
                <label>Severity</label>
                <select className="select" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
              <div className="form-group">
                <label>CVSS Score (0 - 10)</label>
                <input className="input" type="number" step="0.1" min="0" max="10" value={form.cvss_score} onChange={(e) => setForm({ ...form, cvss_score: e.target.value })} />
              </div>
              <div className="form-group">
                <label>Remediation Notes</label>
                <textarea className="textarea" rows={3} value={form.remediation_steps} onChange={(e) => setForm({ ...form, remediation_steps: e.target.value })} placeholder="Patch command or mitigation steps..." />
              </div>
              <button type="submit" className="btn btn-primary" style={{ justifyContent: "center" }}>Save Vulnerability</button>
            </form>
          </div>
        </div>
      )}

      {playbook && (
        <div className="modal-backdrop">
          <div className="modal">
            <div className="card-header">
              <div className="card-title">
                <Sparkles size={16} color="#38bdf8" />
                AI Remediation Playbook {playbook.cve_id ? `— ${playbook.cve_id}` : ""}
              </div>
              <button className="btn btn-sm" onClick={() => setPlaybook(null)}>Close</button>
            </div>
            {loadingPlaybook || playbook.loading ? (
              <p style={{ color: "#94a3b8" }}>Generating tailored remediation steps...</p>
            ) : (
              <div>
                <div style={{ fontSize: 11, color: "#38bdf8", marginBottom: 8 }}>
                  Generated by: {playbook.provider}
                </div>
                <div style={{ whiteSpace: "pre-wrap", fontSize: 13.5, lineHeight: 1.6, background: "#0b1120", padding: 14, borderRadius: 8, border: "1px solid #263248" }}>
                  {playbook.playbook}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

