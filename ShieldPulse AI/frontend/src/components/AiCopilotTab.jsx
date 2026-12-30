import React, { useState } from "react";
import { Send, Sparkles } from "lucide-react";
import { api } from "../api";

const QUICK_PROMPTS = [
  "What should I fix first?",
  "Analyze suspicious login and firewall events",
  "Which assets are most at risk?",
  "Give me an executive board summary",
];

export default function AiCopilotTab() {
  const [messages, setMessages] = useState([
    {
      role: "ai",
      text: "Hello! I'm **ShieldAI**, your Small Business Security Copilot. I have live visibility into your assets, CVEs, and security alerts. Ask me anything about your security posture!",
      provider: "ShieldAI",
    },
  ]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);

  const sendMessage = async (textToSend) => {
    const query = (textToSend ?? input).trim();
    if (!query || loading) return;

    setMessages((prev) => [...prev, { role: "user", text: query }]);
    if (textToSend === undefined) setInput("");
    setLoading(true);

    try {
      const res = await api.sendAiChat(query);
      setMessages((prev) => [
        ...prev,
        {
          role: "ai",
          text: res.reply,
          provider: res.provider,
          recommendations: res.recommendations,
        },
      ]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        { role: "ai", text: `Error reaching AI service: ${err.message}` },
      ]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="card chat-box">
      <div className="card-header">
        <div className="card-title">
          <Sparkles size={18} color="#38bdf8" />
          ShieldAI Security Copilot
        </div>
        <span className="badge badge-info">Context-Aware Live Posture</span>
      </div>

      <div className="chip-row">
        {QUICK_PROMPTS.map((q) => (
          <button key={q} className="chip" onClick={() => sendMessage(q)}>
            {q}
          </button>
        ))}
      </div>

      <div className="chat-messages">
        {messages.map((m, idx) => (
          <div key={idx} className={`msg ${m.role === "user" ? "msg-user" : "msg-ai"}`}>
            {m.provider && m.role === "ai" && (
              <div style={{ fontSize: 11, color: "#38bdf8", marginBottom: 4, fontWeight: 600 }}>
                {m.provider}
              </div>
            )}
            <div>{m.text}</div>
          </div>
        ))}
        {loading && <div className="msg msg-ai">Analyzing live telemetry...</div>}
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          sendMessage();
        }}
        style={{ display: "flex", gap: 8 }}
      >
        <input
          className="input"
          style={{ flex: 1 }}
          placeholder="Ask ShieldAI about vulnerabilities, alerts, or remediation steps..."
          value={input}
          onChange={(e) => setInput(e.target.value)}
        />
        <button type="submit" className="btn btn-primary" disabled={loading}>
          <Send size={14} /> Send
        </button>
      </form>
    </div>
  );
}

