import React, { useState } from "react";
import { Plus, Search, Trash2 } from "lucide-react";
import { api } from "../api";

function barColor(score) {
  if (score >= 75) return "#ef4444";
  if (score >= 50) return "#f97316";
  if (score >= 25) return "#eab308";
  return "#22c55e";
}

export default function AssetsTab({ assets, onReload }) {
  const [search, setSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState("all");
  const [showModal, setShowModal] = useState(false);
  const [form, setForm] = useState({
    name: "",
    hostname: "",
    ip_address: "",
    asset_type: "server",
    os_version: "Ubuntu 22.04 LTS",
    criticality: "high",
    owner: "IT Operations",
    status: "online",
  });

  const filtered = assets.filter((a) => {
    const matchesType = typeFilter === "all" || a.asset_type === typeFilter;
    const q = search.toLowerCase();
    const matchesSearch =
      !q ||
      a.name.toLowerCase().includes(q) ||
      a.hostname.toLowerCase().includes(q) ||
      a.ip_address.toLowerCase().includes(q);
    return matchesType && matchesSearch;
  });

  const handleCreate = async (e) => {
    e.preventDefault();
    await api.createAsset(form);
    setShowModal(false);
    setForm({
      name: "",
      hostname: "",
      ip_address: "",
      asset_type: "server",
      os_version: "Ubuntu 22.04 LTS",
      criticality: "high",
      owner: "IT Operations",
      status: "online",
    });
    onReload();
  };

  const handleDelete = async (id) => {
    await api.deleteAsset(id);
    onReload();
  };

  return (
    <div className="card">
      <div className="card-header">
        <div className="card-title">Asset Inventory ({filtered.length})</div>
        <button className="btn btn-primary" onClick={() => setShowModal(true)}>
          <Plus size={15} /> Add Asset
        </button>
      </div>

      <div className="filters-row">
        <div style={{ position: "relative", flex: 1, minWidth: 220 }}>
          <Search size={14} style={{ position: "absolute", left: 10, top: 11, color: "#94a3b8" }} />
          <input
            className="input"
            style={{ width: "100%", paddingLeft: 30 }}
            placeholder="Search by name, hostname, or IP..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <select className="select" value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
          <option value="all">All Types</option>
          <option value="server">Server</option>
          <option value="database">Database</option>
          <option value="workstation">Workstation</option>
          <option value="network">Network</option>
          <option value="cloud">Cloud</option>
        </select>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Asset</th>
              <th>IP / OS</th>
              <th>Type</th>
              <th>Criticality</th>
              <th>Open Vulns</th>
              <th>Risk Score</th>
              <th>Status</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((a) => (
              <tr key={a.id}>
                <td>
                  <strong>{a.name}</strong>
                  <div style={{ fontSize: 11, color: "#94a3b8" }}>{a.hostname} · {a.owner}</div>
                </td>
                <td>
                  <code>{a.ip_address}</code>
                  <div style={{ fontSize: 11, color: "#94a3b8" }}>{a.os_version}</div>
                </td>
                <td style={{ textTransform: "capitalize" }}>{a.asset_type}</td>
                <td>
                  <span className={`badge badge-${a.criticality}`}>{a.criticality}</span>
                </td>
                <td>{a.open_vulns_count}</td>
                <td>
                  <div className="risk-bar-bg">
                    <div
                      className="risk-bar-fill"
                      style={{ width: `${a.risk_score}%`, background: barColor(a.risk_score) }}
                    />
                  </div>
                  <strong>{a.risk_score}</strong>
                </td>
                <td>
                  <span className={`badge ${a.status === "online" ? "badge-low" : "badge-medium"}`}>
                    {a.status}
                  </span>
                </td>
                <td>
                  <button className="btn btn-sm btn-danger" onClick={() => handleDelete(a.id)} title="Remove asset">
                    <Trash2 size={13} />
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
              <div className="card-title">Add Monitored Asset</div>
              <button className="btn btn-sm" onClick={() => setShowModal(false)}>Close</button>
            </div>
            <form className="form-grid" onSubmit={handleCreate}>
              <div className="form-group">
                <label>Asset Name</label>
                <input className="input" required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="e.g. Accounting File Server" />
              </div>
              <div className="form-group">
                <label>Hostname</label>
                <input className="input" required value={form.hostname} onChange={(e) => setForm({ ...form, hostname: e.target.value })} placeholder="files-01.acme.local" />
              </div>
              <div className="form-group">
                <label>IP Address</label>
                <input className="input" required value={form.ip_address} onChange={(e) => setForm({ ...form, ip_address: e.target.value })} placeholder="10.0.1.30" />
              </div>
              <div className="form-group">
                <label>Type</label>
                <select className="select" value={form.asset_type} onChange={(e) => setForm({ ...form, asset_type: e.target.value })}>
                  <option value="server">Server</option>
                  <option value="database">Database</option>
                  <option value="workstation">Workstation</option>
                  <option value="network">Network</option>
                  <option value="cloud">Cloud</option>
                </select>
              </div>
              <div className="form-group">
                <label>OS / Firmware</label>
                <input className="input" value={form.os_version} onChange={(e) => setForm({ ...form, os_version: e.target.value })} />
              </div>
              <div className="form-group">
                <label>Criticality</label>
                <select className="select" value={form.criticality} onChange={(e) => setForm({ ...form, criticality: e.target.value })}>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
              <div className="form-group">
                <label>Owner</label>
                <input className="input" value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} />
              </div>
              <button type="submit" className="btn btn-primary" style={{ justifyContent: "center" }}>
                Save Asset
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

