import React, { useState } from "react";
import { LifeBuoy, Plus, Clock, FileText, CheckCircle2 } from "lucide-react";
import { api } from "../api";

const STATUSES = ["New", "Investigating", "Contained", "Resolved", "Closed"];

export default function IncidentsTab({ incidents, onReload }) {
  const [showModal, setShowModal] = useState(false);
  const [selectedInc, setSelectedInc] = useState(null);
  const [form, setForm] = useState({
    title: "",
    description: "",
    severity: "high",
    assigned_analyst: "Security Analyst",
  });

  const handleCreate = async (e) => {
    e.preventDefault();
    await api.createIncident(form);
    setShowModal(false);
    setForm({ title: "", description: "", severity: "high", assigned_analyst: "Security Analyst" });
    onReload();
  };

  const handleStatusChange = async (incId, newStatus) => {
    await api.updateIncident(incId, { status: newStatus });
    onReload();
  };

  return (
    <div>
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-header">
          <div className="card-title">
            <LifeBuoy size={18} color="#ef4444" />
            Security Incident Response Management ({incidents.length})
          </div>
          <button className="btn btn-primary" onClick={() => setShowModal(true)}>
            <Plus size={15} /> Create Incident
          </button>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Incident #</th>
                <th>Title & Description</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Assigned Analyst</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {incidents.length === 0 ? (
                <tr>
                  <td colSpan="7" style={{ textAlign: "center", color: "#94a3b8", padding: 24 }}>
                    No security incidents logged. Clean operations.
                  </td>
                </tr>
              ) : (
                incidents.map((inc) => (
                  <tr key={inc.id}>
                    <td>
                      <strong><code>{inc.incident_number}</code></strong>
                    </td>
                    <td>
                      <strong>{inc.title}</strong>
                      <div style={{ fontSize: 11.5, color: "#94a3b8" }}>{inc.description}</div>
                    </td>
                    <td>
                      <span className={`badge badge-${inc.severity}`}>{inc.severity}</span>
                    </td>
                    <td>
                      <select
                        className="select"
                        style={{ padding: "4px 8px", fontSize: 12 }}
                        value={inc.status}
                        onChange={(e) => handleStatusChange(inc.id, e.target.value)}
                      >
                        {STATUSES.map((st) => (
                          <option key={st} value={st}>{st}</option>
                        ))}
                      </select>
                    </td>
                    <td>{inc.assigned_analyst}</td>
                    <td style={{ fontSize: 11.5, color: "#94a3b8", whiteSpace: "nowrap" }}>
                      {new Date(inc.created_at).toLocaleString()}
                    </td>
                    <td>
                      <button className="btn btn-sm" onClick={() => setSelectedInc(inc)}>
                        <FileText size={12} /> Timeline
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Incident Details Modal */}
      {selectedInc && (
        <div className="modal-backdrop">
          <div className="modal" style={{ maxWidth: 600 }}>
            <div className="card-header">
              <div className="card-title">
                [{selectedInc.incident_number}] {selectedInc.title}
              </div>
              <button className="btn btn-sm" onClick={() => setSelectedInc(null)}>Close</button>
            </div>
            <div style={{ fontSize: 13, marginBottom: 14 }}>
              <strong>Description:</strong> {selectedInc.description}
            </div>

            <div style={{ marginBottom: 12, fontWeight: 600, fontSize: 13, color: "#38bdf8" }}>
              <Clock size={13} style={{ marginRight: 6, verticalAlign: "middle" }} />
              Audit Timeline & Investigation Log:
            </div>
            <div style={{ maxHeight: 220, overflowY: "auto", background: "#0b1120", padding: 12, borderRadius: 8, border: "1px solid #263248" }}>
              {selectedInc.timeline?.length > 0 ? (
                selectedInc.timeline.map((item, idx) => (
                  <div key={idx} style={{ fontSize: 12, borderBottom: "1px solid #1e293b", padding: "6px 0" }}>
                    <span style={{ color: "#94a3b8" }}>{new Date(item.timestamp).toLocaleTimeString()}</span> — <strong>{item.action}</strong> by <code>{item.user}</code>
                  </div>
                ))
              ) : (
                <div style={{ color: "#94a3b8", fontSize: 12 }}>No timeline entries.</div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Create Incident Modal */}
      {showModal && (
        <div className="modal-backdrop">
          <div className="modal">
            <div className="card-header">
              <div className="card-title">Create Security Incident</div>
              <button className="btn btn-sm" onClick={() => setShowModal(false)}>Close</button>
            </div>
            <form className="form-grid" onSubmit={handleCreate}>
              <div className="form-group">
                <label>Incident Title</label>
                <input
                  className="input"
                  required
                  value={form.title}
                  onChange={(e) => setForm({ ...form, title: e.target.value })}
                  placeholder="e.g. Distributed SSH Brute-Force & Compromise Probe"
                />
              </div>
              <div className="form-group">
                <label>Description</label>
                <textarea
                  className="textarea"
                  rows={3}
                  required
                  value={form.description}
                  onChange={(e) => setForm({ ...form, description: e.target.value })}
                  placeholder="Details of the anomalous activity, target systems, and affected accounts..."
                />
              </div>
              <div className="form-group">
                <label>Severity</label>
                <select
                  className="select"
                  value={form.severity}
                  onChange={(e) => setForm({ ...form, severity: e.target.value })}
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
              <div className="form-group">
                <label>Assigned Lead Analyst</label>
                <input
                  className="input"
                  value={form.assigned_analyst}
                  onChange={(e) => setForm({ ...form, assigned_analyst: e.target.value })}
                />
              </div>
              <button type="submit" className="btn btn-primary" style={{ justifyContent: "center" }}>
                Log Incident
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
