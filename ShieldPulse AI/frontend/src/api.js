const API_BASE = import.meta.env.VITE_API_URL || "/api";

function getToken() {
  return localStorage.getItem("shieldpulse_token") || "";
}

async function request(path, options = {}) {
  const headers = {
    "Content-Type": "application/json",
    ...(options.headers || {}),
  };
  const token = getToken();
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });
  if (!res.ok) {
    const text = await res.text();
    let errMsg = `Request failed (${res.status})`;
    try {
      const parsed = JSON.parse(text);
      if (parsed.detail) errMsg = parsed.detail;
    } catch {}
    throw new Error(errMsg);
  }
  return res.json();
}

export const api = {
  // Auth
  login: (username, password) =>
    request("/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }),
  register: (data) => request("/auth/register", { method: "POST", body: JSON.stringify(data) }),
  getProfile: () => request("/auth/me"),

  // Dashboard & Risk
  getDashboard: () => request("/dashboard"),
  recalculateRisk: () => request("/risk/recalculate", { method: "POST" }),

  // Assets
  getAssets: (params = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request(`/assets${qs ? `?${qs}` : ""}`);
  },
  createAsset: (data) => request("/assets", { method: "POST", body: JSON.stringify(data) }),
  updateAsset: (id, data) => request(`/assets/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  deleteAsset: (id) => request(`/assets/${id}`, { method: "DELETE" }),

  // Vulnerabilities & NVD
  getVulnerabilities: (params = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request(`/vulnerabilities${qs ? `?${qs}` : ""}`);
  },
  createVulnerability: (data) => request("/vulnerabilities", { method: "POST", body: JSON.stringify(data) }),
  updateVulnerability: (id, data) => request(`/vulnerabilities/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  deleteVulnerability: (id) => request(`/vulnerabilities/${id}`, { method: "DELETE" }),
  lookupNvdCve: (cveId) => request(`/vulnerabilities/nvd/${cveId}`),

  // Security Events & Log Ingest
  getEvents: (params = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request(`/events${qs ? `?${qs}` : ""}`);
  },
  toggleAckEvent: (id) => request(`/events/${id}/acknowledge`, { method: "PATCH" }),
  simulateEvent: () => request("/events/simulate", { method: "POST" }),
  ingestLogs: (sourceType, logs) =>
    request("/events/ingest", { method: "POST", body: JSON.stringify({ source_type: sourceType, logs }) }),

  // Threat Detection
  getThreats: () => request("/threats"),
  evaluateThreats: () => request("/threats/evaluate", { method: "POST" }),

  // ML Anomalies
  getMlAnomalies: () => request("/ml/anomalies"),
  trainAndPredictMl: () => request("/ml/train-predict", { method: "POST" }),

  // Network Scanner
  runScan: (target, scanType, assetId = null) =>
    request("/scanner/scan", {
      method: "POST",
      body: JSON.stringify({ target, scan_type: scanType, asset_id: assetId }),
    }),

  // Incidents
  getIncidents: () => request("/incidents"),
  createIncident: (data) => request("/incidents", { method: "POST", body: JSON.stringify(data) }),
  updateIncident: (id, data) => request(`/incidents/${id}`, { method: "PATCH", body: JSON.stringify(data) }),

  // AI Copilot
  // AI Copilot & Playbooks
  getAiBrief: () => request("/ai/brief"),
  sendAiChat: (message) => request("/ai/chat", { method: "POST", body: JSON.stringify({ message }) }),
  getAiPlaybook: (vulnId) => request(`/ai/remediation/${vulnId}`),

  // Reports
  getReportSummary: () => request("/reports/summary"),
  exportCsvUrl: () => `${API_BASE}/reports/export?format=csv`,
  exportJsonUrl: () => `${API_BASE}/reports/export?format=json`,
  exportPdfUrl: () => `${API_BASE}/reports/pdf`,
};
