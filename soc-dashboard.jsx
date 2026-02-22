import { useState, useEffect, useRef } from "react";
import { AreaChart, Area, BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, PieChart, Pie, Cell } from "recharts";

const COLORS = {
  bg: "#070B14",
  bgCard: "#0D1526",
  bgCardAlt: "#111B30",
  border: "#1A2A4A",
  accent: "#00D4FF",
  accentGlow: "rgba(0,212,255,0.15)",
  red: "#FF3860",
  redGlow: "rgba(255,56,96,0.15)",
  yellow: "#FFD060",
  green: "#00E5A0",
  greenGlow: "rgba(0,229,160,0.12)",
  purple: "#9B6DFF",
  muted: "#3A5070",
  text: "#C8D8F0",
  textDim: "#5A7A9A",
};

const FONT = "'JetBrains Mono', 'Fira Code', monospace";

// Wazuh rule level → severity label
// Level 0–3: LOW, 4–7: MEDIUM, 8–11: HIGH, 12–15: CRITICAL
const levelToSeverity = (level) => {
  if (level >= 12) return "CRITICAL";
  if (level >= 8)  return "HIGH";
  if (level >= 4)  return "MEDIUM";
  return "LOW";
};

const severityColor = (s) => ({ CRITICAL: COLORS.red, HIGH: "#FF8C42", MEDIUM: COLORS.yellow, LOW: COLORS.green }[s] || COLORS.muted);

// ── Real Wazuh logs (from eram-VirtualBox, 2026-02-22) ──────────────────────
const REAL_LOGS = [
  {
    timestamp: "2026-02-22T14:31:05.022+0500",
    rule: { level: 3, description: "Wazuh server started.", id: "502" },
    agent: { id: "000", name: "eram-VirtualBox" },
    manager: { name: "eram-VirtualBox" },
    wazuh_id: "1771752665.0",
    full_log: "ossec: Manager started.",
    decoder: { name: "ossec" },
    location: "wazuh-monitord",
    groups: ["ossec"],
    compliance: { pci_dss: "10.6.1", gdpr: "IV_35.7.d", hipaa: "164.312.b", nist: "AU.6" },
    mitre: null,
    data: null,
  },
  {
    timestamp: "2026-02-22T14:35:56.621+0500",
    rule: { level: 3, description: "PAM: Login session opened.", id: "5501" },
    agent: { id: "000", name: "eram-VirtualBox" },
    manager: { name: "eram-VirtualBox" },
    wazuh_id: "1771752956.251",
    full_log: "Feb 22 09:35:56 eram-VirtualBox sudo[7968]: pam_unix(sudo:session): session opened for user root(uid=0) by eram(uid=1000)",
    decoder: { name: "pam" },
    location: "journald",
    groups: ["pam", "syslog", "authentication_success"],
    compliance: { pci_dss: "10.2.5", gdpr: "IV_32.2", hipaa: "164.312.b", nist: "AU.14, AC.7" },
    mitre: { id: "T1078", tactic: "Defense Evasion, Persistence, Privilege Escalation, Initial Access", technique: "Valid Accounts" },
    data: { srcuser: "eram", dstuser: "root", uid: "1000" },
  },
  {
    timestamp: "2026-02-22T14:35:56.614+0500",
    rule: { level: 3, description: "Successful sudo to ROOT executed.", id: "5402" },
    agent: { id: "000", name: "eram-VirtualBox" },
    manager: { name: "eram-VirtualBox" },
    wazuh_id: "1771752956.686",
    full_log: "Feb 22 09:35:56 eram-VirtualBox sudo[7968]: eram : TTY=pts/0 ; PWD=/home/eram ; USER=root ; COMMAND=/usr/bin/systemctl status wazuh-manager",
    decoder: { name: "sudo" },
    location: "journald",
    groups: ["syslog", "sudo"],
    compliance: { pci_dss: "10.2.5, 10.2.2", gdpr: "IV_32.2", hipaa: "164.312.b", nist: "AU.14, AC.7, AC.6" },
    mitre: { id: "T1548.003", tactic: "Privilege Escalation, Defense Evasion", technique: "Sudo and Sudo Caching" },
    data: { srcuser: "eram", dstuser: "root", tty: "pts/0", pwd: "/home/eram", command: "/usr/bin/systemctl status wazuh-manager" },
  },
  {
    timestamp: "2026-02-22T14:36:00.630+0500",
    rule: { level: 3, description: "PAM: Login session closed.", id: "5502" },
    agent: { id: "000", name: "eram-VirtualBox" },
    manager: { name: "eram-VirtualBox" },
    wazuh_id: "1771752960.1237",
    full_log: "Feb 22 09:36:00 eram-VirtualBox sudo[7968]: pam_unix(sudo:session): session closed for user root",
    decoder: { name: "pam" },
    location: "journald",
    groups: ["pam", "syslog"],
    compliance: { pci_dss: "10.2.5", gdpr: "IV_32.2", hipaa: "164.312.b", nist: "AU.14, AC.7" },
    mitre: null,
    data: { dstuser: "root" },
  },
];

// Convert a raw Wazuh log to the alert shape the dashboard uses
const logToAlert = (log, idx) => {
  const severity = levelToSeverity(log.rule.level);
  const ts = new Date(log.timestamp);
  const timeStr = ts.toLocaleTimeString("en-US", { hour12: false });
  const src = log.data?.srcuser ? `user:${log.data.srcuser}` : log.agent.name;
  const dst = log.data?.dstuser ? `user:${log.data.dstuser}` : log.manager.name;
  return {
    id: idx + 1,
    type: log.rule.description,
    severity,
    src,
    dst,
    port: "—",
    time: timeStr,
    timestamp: log.timestamp,
    rule: `RULE-${log.rule.id}`,
    ruleId: log.rule.id,
    ruleLevel: log.rule.level,
    agent: log.agent.name,
    agentId: log.agent.id,
    detail: log.full_log,
    groups: log.groups?.join(", ") || "—",
    location: log.location,
    compliance: log.compliance,
    mitre: log.mitre,
    data: log.data,
    wazuh_id: log.wazuh_id,
    decoder: log.decoder?.name,
    raw: JSON.stringify({
      timestamp: log.timestamp,
      rule: { level: log.rule.level, description: log.rule.description, id: log.rule.id },
      agent: log.agent,
      manager: log.manager,
      decoder: log.decoder,
      location: log.location,
      full_log: log.full_log,
      ...(log.data ? { data: log.data } : {}),
      ...(log.mitre ? { mitre: log.mitre } : {}),
    }, null, 2),
    isReal: true,
  };
};

// Simulated alerts appended after the real ones (for the live-stream effect)
const generateAlert = (id) => {
  const types = ["Brute Force", "SSH Login Attempt", "Port Scan Detected", "File Integrity Alert", "Privilege Escalation"];
  const severities = ["HIGH", "MEDIUM", "LOW"];
  const src = ["192.168.1.", "10.0.0.", "172.16.4."][Math.floor(Math.random() * 3)] + Math.floor(Math.random() * 254 + 1);
  const type = types[Math.floor(Math.random() * types.length)];
  const level = Math.floor(Math.random() * 8 + 1);
  const severity = levelToSeverity(level);
  return {
    id,
    type,
    severity,
    src,
    dst: "eram-VirtualBox",
    port: [22, 80, 443, 3306][Math.floor(Math.random() * 4)],
    time: new Date().toLocaleTimeString("en-US", { hour12: false }),
    timestamp: new Date().toISOString(),
    rule: `RULE-${Math.floor(Math.random() * 9000 + 1000)}`,
    ruleLevel: level,
    agent: "eram-VirtualBox",
    agentId: "000",
    detail: `Simulated: ${type} detected on eram-VirtualBox.`,
    groups: "syslog",
    location: "journald",
    compliance: { nist: "AU.6" },
    mitre: null,
    data: null,
    wazuh_id: `sim-${id}`,
    decoder: "ossec",
    raw: `{\n  "timestamp": "${new Date().toISOString()}",\n  "rule": { "level": ${level}, "description": "${type}" },\n  "agent": { "name": "eram-VirtualBox" }\n}`,
    isReal: false,
  };
};

// Real logs seed the feed (most recent first)
const initialAlerts = [...REAL_LOGS].reverse().map((log, i) => logToAlert(log, i));

const attackData = [
  { name: "00:00", bruteForce: 4, sqli: 2, phishing: 1 },
  { name: "04:00", bruteForce: 7, sqli: 3, phishing: 2 },
  { name: "08:00", bruteForce: 12, sqli: 8, phishing: 5 },
  { name: "12:00", bruteForce: 19, sqli: 14, phishing: 9 },
  { name: "16:00", bruteForce: 15, sqli: 10, phishing: 7 },
  { name: "20:00", bruteForce: 22, sqli: 16, phishing: 11 },
  { name: "Now", bruteForce: 18, sqli: 12, phishing: 8 },
];

const threatPie = [
  { name: "Brute Force", value: 38 },
  { name: "SQLi", value: 24 },
  { name: "Phishing", value: 18 },
  { name: "Port Scan", value: 12 },
  { name: "Other", value: 8 },
];
const PIE_COLORS = [COLORS.red, COLORS.purple, COLORS.yellow, COLORS.accent, COLORS.muted];

const endpoints = [
  { name: "Wazuh Manager", status: "ACTIVE", version: "4.7.2", uptime: "Active since 14:31 PKT", events: "4 events" },
  { name: "eram-VirtualBox (agent-000)", status: "ACTIVE", version: "4.x", last: "14:36:00 PKT" },
  { name: "agent-001 (web-srv)", status: "ACTIVE", version: "4.7.1", last: "live" },
  { name: "agent-002 (db-srv)", status: "ACTIVE", version: "4.7.1", last: "live" },
  { name: "agent-003 (win-ws)", status: "WARNING", version: "4.6.0", last: "12s ago" },
  { name: "agent-004 (dev-srv)", status: "INACTIVE", version: "4.5.2", last: "2m ago" },
];

const networkNodes = [
  { id: "fw", label: "Firewall", x: 50, y: 50, type: "fw" },
  { id: "web", label: "Web Server", x: 20, y: 30, type: "server" },
  { id: "db", label: "DB Server", x: 80, y: 30, type: "server", alert: true },
  { id: "ws1", label: "WS-001", x: 15, y: 70, type: "endpoint" },
  { id: "ws2", label: "WS-002", x: 35, y: 75, type: "endpoint" },
  { id: "ws3", label: "WS-003", x: 65, y: 75, type: "endpoint", warn: true },
  { id: "ext", label: "External", x: 50, y: 8, type: "external" },
];
const networkEdges = [
  ["ext", "fw"], ["fw", "web"], ["fw", "db"], ["web", "ws1"], ["web", "ws2"], ["db", "ws3"], ["fw", "ws3"],
];

const css = `
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;500;600;700&family=Orbitron:wght@700;900&display=swap');

  * { box-sizing: border-box; margin: 0; padding: 0; }
  
  .soc-root {
    font-family: ${FONT};
    background: ${COLORS.bg};
    color: ${COLORS.text};
    min-height: 100vh;
    display: flex;
    overflow: hidden;
  }
  
  ::-webkit-scrollbar { width: 4px; }
  ::-webkit-scrollbar-track { background: ${COLORS.bg}; }
  ::-webkit-scrollbar-thumb { background: ${COLORS.border}; border-radius: 2px; }

  .sidebar {
    width: 220px;
    min-width: 220px;
    background: ${COLORS.bgCard};
    border-right: 1px solid ${COLORS.border};
    display: flex;
    flex-direction: column;
    padding: 0;
    position: relative;
    z-index: 10;
  }

  .sidebar-logo {
    padding: 24px 20px 20px;
    border-bottom: 1px solid ${COLORS.border};
  }
  .logo-title {
    font-family: 'Orbitron', sans-serif;
    font-size: 14px;
    font-weight: 900;
    color: ${COLORS.accent};
    letter-spacing: 2px;
    text-shadow: 0 0 20px ${COLORS.accent};
  }
  .logo-sub {
    font-size: 9px;
    color: ${COLORS.textDim};
    letter-spacing: 3px;
    margin-top: 2px;
  }

  .sidebar-status {
    padding: 12px 20px;
    border-bottom: 1px solid ${COLORS.border};
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .pulse-dot {
    width: 8px; height: 8px;
    border-radius: 50%;
    background: ${COLORS.green};
    box-shadow: 0 0 8px ${COLORS.green};
    animation: pulse 2s infinite;
    flex-shrink: 0;
  }
  @keyframes pulse { 0%,100% { opacity:1; transform:scale(1); } 50% { opacity:.6; transform:scale(1.3); } }
  .status-text { font-size: 10px; color: ${COLORS.green}; letter-spacing: 1px; }

  .sidebar-nav { padding: 16px 0; flex: 1; }
  .nav-section { padding: 4px 0; }
  .nav-label {
    padding: 6px 20px 4px;
    font-size: 9px;
    color: ${COLORS.muted};
    letter-spacing: 3px;
    text-transform: uppercase;
  }
  .nav-item {
    padding: 10px 20px;
    cursor: pointer;
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 11px;
    color: ${COLORS.textDim};
    transition: all 0.2s;
    border-left: 2px solid transparent;
    position: relative;
  }
  .nav-item:hover { color: ${COLORS.text}; background: ${COLORS.accentGlow}; }
  .nav-item.active {
    color: ${COLORS.accent};
    border-left-color: ${COLORS.accent};
    background: ${COLORS.accentGlow};
  }
  .nav-badge {
    margin-left: auto;
    background: ${COLORS.red};
    color: white;
    font-size: 9px;
    padding: 1px 5px;
    border-radius: 8px;
    font-weight: 700;
  }

  .sidebar-footer {
    padding: 16px 20px;
    border-top: 1px solid ${COLORS.border};
    font-size: 9px;
    color: ${COLORS.muted};
    letter-spacing: 1px;
  }

  .main {
    flex: 1;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
  }

  .topbar {
    padding: 14px 24px;
    border-bottom: 1px solid ${COLORS.border};
    background: ${COLORS.bgCard};
    display: flex;
    align-items: center;
    justify-content: space-between;
    position: sticky;
    top: 0;
    z-index: 5;
  }
  .topbar-title {
    font-family: 'Orbitron', sans-serif;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 2px;
    color: ${COLORS.text};
  }
  .topbar-right { display: flex; align-items: center; gap: 16px; }
  .topbar-time { font-size: 11px; color: ${COLORS.textDim}; letter-spacing: 1px; }
  .threat-level {
    padding: 4px 12px;
    border: 1px solid ${COLORS.red};
    color: ${COLORS.red};
    font-size: 10px;
    letter-spacing: 2px;
    animation: blink 2s infinite;
  }
  @keyframes blink { 0%,100% { opacity:1 } 50% { opacity:.5 } }

  .content { padding: 20px 24px; display: flex; flex-direction: column; gap: 20px; flex: 1; }

  .kpi-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
  .kpi-card {
    background: ${COLORS.bgCard};
    border: 1px solid ${COLORS.border};
    padding: 16px;
    position: relative;
    overflow: hidden;
    transition: border-color 0.3s;
  }
  .kpi-card::before {
    content: '';
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 2px;
    background: var(--accent);
  }
  .kpi-card:hover { border-color: var(--accent); }
  .kpi-label { font-size: 9px; color: ${COLORS.textDim}; letter-spacing: 2px; text-transform: uppercase; margin-bottom: 8px; }
  .kpi-value { font-family: 'Orbitron', sans-serif; font-size: 28px; font-weight: 700; color: var(--accent); line-height: 1; }
  .kpi-sub { font-size: 9px; color: ${COLORS.textDim}; margin-top: 6px; }
  .kpi-delta { font-size: 10px; margin-top: 4px; }

  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
  .grid-3 { display: grid; grid-template-columns: 2fr 1fr; gap: 16px; }

  .card {
    background: ${COLORS.bgCard};
    border: 1px solid ${COLORS.border};
    display: flex;
    flex-direction: column;
  }
  .card-header {
    padding: 12px 16px;
    border-bottom: 1px solid ${COLORS.border};
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .card-title { font-size: 11px; letter-spacing: 2px; color: ${COLORS.text}; text-transform: uppercase; }
  .card-badge {
    font-size: 9px;
    padding: 2px 8px;
    border: 1px solid;
    border-radius: 0;
    letter-spacing: 1px;
  }
  .card-body { padding: 16px; flex: 1; }

  .alerts-list { display: flex; flex-direction: column; gap: 1px; max-height: 380px; overflow-y: auto; }
  .alert-row {
    padding: 10px 16px;
    display: grid;
    grid-template-columns: 70px 120px 1fr 90px 60px;
    gap: 8px;
    align-items: center;
    cursor: pointer;
    transition: background 0.15s;
    border-left: 2px solid transparent;
    font-size: 10px;
    background: ${COLORS.bgCard};
  }
  .alert-row:hover { background: ${COLORS.bgCardAlt}; }
  .alert-row.selected { background: ${COLORS.bgCardAlt}; border-left-color: ${COLORS.accent}; }
  .alert-row.new { animation: slideIn 0.3s ease; }
  @keyframes slideIn { from { opacity:0; transform:translateX(-10px); } to { opacity:1; transform:translateX(0); } }

  .sev-badge {
    padding: 2px 6px;
    font-size: 8px;
    font-weight: 700;
    letter-spacing: 1px;
    border: 1px solid;
    text-align: center;
  }
  .alert-col-dim { color: ${COLORS.textDim}; }
  .alert-col-src { color: ${COLORS.accent}; font-size: 9px; }

  .detail-panel {
    background: ${COLORS.bgCardAlt};
    border: 1px solid ${COLORS.border};
    padding: 20px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .detail-header { display: flex; align-items: center; justify-content: space-between; }
  .detail-title { font-family: 'Orbitron', sans-serif; font-size: 13px; color: ${COLORS.accent}; }
  .detail-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .detail-field { display: flex; flex-direction: column; gap: 3px; }
  .detail-field-label { font-size: 8px; color: ${COLORS.muted}; letter-spacing: 2px; text-transform: uppercase; }
  .detail-field-value { font-size: 11px; color: ${COLORS.text}; }
  .detail-raw {
    background: ${COLORS.bg};
    padding: 12px;
    font-size: 9px;
    color: ${COLORS.green};
    border: 1px solid ${COLORS.border};
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-all;
    line-height: 1.6;
  }
  .action-btn {
    padding: 8px 16px;
    background: transparent;
    border: 1px solid;
    font-family: ${FONT};
    font-size: 10px;
    letter-spacing: 1px;
    cursor: pointer;
    transition: all 0.2s;
    text-transform: uppercase;
  }
  .action-btn:hover { filter: brightness(1.3); }
  .btn-row { display: flex; gap: 8px; flex-wrap: wrap; }

  .endpoint-list { display: flex; flex-direction: column; gap: 8px; padding: 16px; }
  .endpoint-row {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px 12px;
    background: ${COLORS.bg};
    border: 1px solid ${COLORS.border};
    font-size: 10px;
  }
  .ep-status-dot { width: 6px; height: 6px; border-radius: 50%; flex-shrink: 0; }
  .ep-name { flex: 1; color: ${COLORS.text}; }
  .ep-meta { color: ${COLORS.textDim}; font-size: 9px; }
  .ep-badge {
    font-size: 8px;
    padding: 2px 6px;
    letter-spacing: 1px;
    font-weight: 700;
  }

  .network-svg { width: 100%; height: 280px; }

  .pie-legend { display: flex; flex-direction: column; gap: 6px; margin-top: 8px; }
  .pie-legend-item { display: flex; align-items: center; gap: 8px; font-size: 10px; color: ${COLORS.textDim}; }
  .pie-legend-dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
  .pie-legend-val { margin-left: auto; color: ${COLORS.text}; font-weight: 600; }

  .chart-tooltip {
    background: ${COLORS.bgCardAlt} !important;
    border: 1px solid ${COLORS.border} !important;
    font-family: ${FONT} !important;
    font-size: 10px !important;
    color: ${COLORS.text} !important;
  }
`;

export default function SOCDashboard() {
  const [activeNav, setActiveNav] = useState("overview");
  const [alerts, setAlerts] = useState(initialAlerts);
  const [selected, setSelected] = useState(null);
  const [time, setTime] = useState(new Date().toLocaleTimeString("en-US", { hour12: false }));
  const [newIds, setNewIds] = useState(new Set());
  const alertIdRef = useRef(initialAlerts.length + 1);

  useEffect(() => {
    const t = setInterval(() => setTime(new Date().toLocaleTimeString("en-US", { hour12: false })), 1000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    const interval = setInterval(() => {
      const a = generateAlert(alertIdRef.current++);
      setAlerts(prev => [a, ...prev.slice(0, 49)]);
      setNewIds(prev => new Set([...prev, a.id]));
      setTimeout(() => setNewIds(prev => { const n = new Set(prev); n.delete(a.id); return n; }), 500);
    }, 3000 + Math.random() * 4000);
    return () => clearInterval(interval);
  }, []);

  const critCount = alerts.filter(a => a.severity === "CRITICAL").length;
  const highCount = alerts.filter(a => a.severity === "HIGH").length;

  const navItems = [
    { id: "overview", label: "OVERVIEW", icon: "⬡" },
    { id: "incidents", label: "INCIDENTS", icon: "⚠", badge: critCount },
    { id: "network", label: "NETWORK MAP", icon: "◈" },
    { id: "endpoints", label: "ENDPOINTS", icon: "⬢" },
    { id: "rules", label: "RULE SETS", icon: "≡" },
  ];

  const epStatusColor = (s) => ({ ACTIVE: COLORS.green, WARNING: COLORS.yellow, INACTIVE: COLORS.muted }[s] || COLORS.muted);
  const epStatusGlow = (s) => ({ ACTIVE: COLORS.green, WARNING: COLORS.yellow, INACTIVE: COLORS.muted }[s] || COLORS.muted);

  return (
    <>
      <style>{css}</style>
      <div className="soc-root">
        {/* SIDEBAR */}
        <div className="sidebar">
          <div className="sidebar-logo">
            <div className="logo-title">SOC_OS</div>
            <div className="logo-sub">SECURITY OPERATIONS</div>
          </div>
          <div className="sidebar-status">
            <div className="pulse-dot" />
            <div className="status-text">SYSTEMS NOMINAL</div>
          </div>
          <div className="sidebar-nav">
            <div className="nav-label">NAVIGATION</div>
            {navItems.map(item => (
              <div
                key={item.id}
                className={`nav-item ${activeNav === item.id ? "active" : ""}`}
                onClick={() => setActiveNav(item.id)}
              >
                <span>{item.icon}</span>
                <span>{item.label}</span>
                {item.badge > 0 && <span className="nav-badge">{item.badge}</span>}
              </div>
            ))}
          </div>
          <div className="sidebar-footer">
            <div>WAZUH v4.7.2</div>
            <div style={{ marginTop: 4 }}>SESSION: ANALYST-01</div>
          </div>
        </div>

        {/* MAIN */}
        <div className="main">
          {/* TOPBAR */}
          <div className="topbar">
            <div className="topbar-title">
              {activeNav === "overview" && "SECURITY OVERVIEW"}
              {activeNav === "incidents" && "INCIDENT MANAGEMENT"}
              {activeNav === "network" && "NETWORK TOPOLOGY"}
              {activeNav === "endpoints" && "ENDPOINT STATUS"}
              {activeNav === "rules" && "DETECTION RULES"}
            </div>
            <div className="topbar-right">
              <div className="topbar-time">UTC {time}</div>
              <div className="threat-level">THREAT: HIGH</div>
            </div>
          </div>

          <div className="content">
            {/* KPI ROW */}
            <div className="kpi-row">
              {[
                { label: "Active Alerts", value: alerts.length, sub: `${alerts.filter(a=>a.severity==="CRITICAL").length} critical`, accent: COLORS.red, delta: `${REAL_LOGS.length} real logs` },
                { label: "Events / Min", value: "1,847", sub: "4 real events today", accent: COLORS.accent, delta: "▲ nominal" },
                { label: "Sudo Escalations", value: "2", sub: "eram → root", accent: COLORS.yellow, delta: "14:35 PKT" },
                { label: "Endpoint Agents", value: "5/6", sub: "1 inactive", accent: COLORS.green, delta: "eram-VirtualBox OK" },
              ].map((k, i) => (
                <div className="kpi-card" key={i} style={{ "--accent": k.accent }}>
                  <div className="kpi-label">{k.label}</div>
                  <div className="kpi-value">{k.value}</div>
                  <div className="kpi-sub">{k.sub}</div>
                  <div className="kpi-delta" style={{ color: k.accent }}>{k.delta}</div>
                </div>
              ))}
            </div>

            {/* ALERTS + DETAIL */}
            <div className="grid-3">
              {/* LIVE ALERTS */}
              <div className="card">
                <div className="card-header">
                  <div className="card-title">⚡ LIVE ALERTS FEED</div>
                  <div className="card-badge" style={{ borderColor: COLORS.red, color: COLORS.red }}>LIVE</div>
                </div>
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "70px 1fr 110px 60px 50px",
                    gap: 8,
                    padding: "8px 16px",
                    fontSize: 9,
                    color: COLORS.muted,
                    borderBottom: `1px solid ${COLORS.border}`,
                    letterSpacing: "1px",
                  }}
                >
                  <span>SEVERITY</span><span>RULE DESCRIPTION</span><span>AGENT</span><span>RULE ID</span><span>TIME</span>
                </div>
                <div className="alerts-list">
                  {alerts.map(a => (
                    <div
                      key={a.id}
                      className={`alert-row${selected?.id === a.id ? " selected" : ""}${newIds.has(a.id) ? " new" : ""}`}
                      onClick={() => setSelected(a)}
                      style={{ gridTemplateColumns: "70px 1fr 110px 60px 50px", borderLeft: a.isReal ? `2px solid ${COLORS.accent}60` : "2px solid transparent" }}
                    >
                      <div className="sev-badge" style={{ color: severityColor(a.severity), borderColor: severityColor(a.severity) }}>
                        {a.severity}
                      </div>
                      <div style={{ color: COLORS.text, fontWeight: 500, fontSize: 10, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                           title={a.type}>{a.type}</div>
                      <div className="alert-col-src" style={{ fontSize: 9, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{a.agent}</div>
                      <div className="alert-col-dim" style={{ fontSize: 9 }}>{a.ruleId || a.rule}</div>
                      <div className="alert-col-dim" style={{ fontSize: 9 }}>{a.time}</div>
                    </div>
                  ))}
                </div>
              </div>

              {/* DETAIL PANEL */}
              <div style={{ display: "flex", flexDirection: "column", gap: 0 }}>
                {selected ? (
                  <div className="detail-panel" style={{ flex: 1 }}>
                    <div className="detail-header">
                      <div className="detail-title">{selected.type.toUpperCase()}</div>
                      <div className="sev-badge" style={{ color: severityColor(selected.severity), borderColor: severityColor(selected.severity) }}>
                        {selected.severity}
                      </div>
                    </div>
                    {/* Core fields */}
                    <div className="detail-grid">
                      {[
                        ["RULE ID", selected.ruleId || selected.rule],
                        ["RULE LEVEL", selected.ruleLevel !== undefined ? `Level ${selected.ruleLevel}` : "—"],
                        ["AGENT", `${selected.agent} (ID:${selected.agentId || "000"})`],
                        ["DECODER", selected.decoder || "—"],
                        ["SOURCE", selected.src],
                        ["DESTINATION", selected.dst],
                        ["LOCATION", selected.location || "—"],
                        ["EVENT ID", selected.wazuh_id || "—"],
                        ["TIMESTAMP", selected.timestamp ? new Date(selected.timestamp).toLocaleString("en-US", { hour12: false }) : selected.time],
                        ["GROUPS", selected.groups || "—"],
                      ].map(([l, v]) => (
                        <div className="detail-field" key={l}>
                          <div className="detail-field-label">{l}</div>
                          <div className="detail-field-value" style={{ wordBreak: "break-all", fontSize: 10 }}>{v}</div>
                        </div>
                      ))}
                    </div>

                    {/* MITRE ATT&CK */}
                    {selected.mitre && (
                      <div style={{ background: COLORS.bg, border: `1px solid ${COLORS.purple}40`, padding: "10px 12px" }}>
                        <div style={{ fontSize: 8, color: COLORS.purple, letterSpacing: 2, marginBottom: 6 }}>MITRE ATT&CK</div>
                        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
                          {[["TECHNIQUE ID", selected.mitre.id], ["TECHNIQUE", selected.mitre.technique], ["TACTIC(S)", selected.mitre.tactic]].map(([l, v]) => (
                            <div key={l}>
                              <div style={{ fontSize: 8, color: COLORS.muted, letterSpacing: 1 }}>{l}</div>
                              <div style={{ fontSize: 10, color: COLORS.purple, marginTop: 2 }}>{v}</div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Compliance */}
                    {selected.compliance && (
                      <div style={{ background: COLORS.bg, border: `1px solid ${COLORS.accent}20`, padding: "10px 12px" }}>
                        <div style={{ fontSize: 8, color: COLORS.accent, letterSpacing: 2, marginBottom: 6 }}>COMPLIANCE FRAMEWORKS</div>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                          {Object.entries(selected.compliance).map(([k, v]) => (
                            <div key={k} style={{ fontSize: 9, color: COLORS.textDim, background: COLORS.accentGlow, border: `1px solid ${COLORS.border}`, padding: "2px 7px" }}>
                              <span style={{ color: COLORS.accent }}>{k.toUpperCase()}: </span>{v}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Full log */}
                    <div>
                      <div style={{ fontSize: 9, color: COLORS.muted, letterSpacing: 2, marginBottom: 6 }}>FULL LOG</div>
                      <div className="detail-raw" style={{ color: COLORS.text, fontSize: 9 }}>{selected.detail}</div>
                    </div>

                    {/* Raw JSON */}
                    <div>
                      <div style={{ fontSize: 9, color: COLORS.muted, letterSpacing: 2, marginBottom: 6 }}>RAW JSON</div>
                      <div className="detail-raw">{selected.raw}</div>
                    </div>

                    <div className="btn-row">
                      <button className="action-btn" style={{ borderColor: COLORS.red, color: COLORS.red }}>Block IP</button>
                      <button className="action-btn" style={{ borderColor: COLORS.yellow, color: COLORS.yellow }}>Escalate</button>
                      <button className="action-btn" style={{ borderColor: COLORS.green, color: COLORS.green }}>Resolve</button>
                    </div>
                  </div>
                ) : (
                  <div className="detail-panel" style={{ flex: 1, alignItems: "center", justifyContent: "center", display: "flex" }}>
                    <div style={{ textAlign: "center", color: COLORS.muted }}>
                      <div style={{ fontSize: 28, marginBottom: 12, opacity: 0.3 }}>◈</div>
                      <div style={{ fontSize: 10, letterSpacing: 2 }}>SELECT AN ALERT</div>
                      <div style={{ fontSize: 9, marginTop: 6, color: COLORS.textDim }}>Click any alert to view details</div>
                    </div>
                  </div>
                )}
              </div>
            </div>

            {/* RECENT INCIDENTS — from real Wazuh logs */}
            <div className="card">
              <div className="card-header">
                <div className="card-title">📋 RECENT INCIDENTS — eram-VirtualBox</div>
                <div style={{ fontSize: 9, color: COLORS.textDim, letterSpacing: 1 }}>
                  SOURCE: wazuh-manager live export · 2026-02-22
                </div>
              </div>
              <div style={{ overflowX: "auto" }}>
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 10, fontFamily: FONT }}>
                  <thead>
                    <tr style={{ borderBottom: `1px solid ${COLORS.border}` }}>
                      {["TIMESTAMP (PKT)", "RULE ID", "LVL", "SEVERITY", "DESCRIPTION", "AGENT", "DECODER", "GROUPS"].map(h => (
                        <th key={h} style={{ padding: "8px 14px", textAlign: "left", fontSize: 8, color: COLORS.muted, letterSpacing: 2, fontWeight: 500, whiteSpace: "nowrap" }}>{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {REAL_LOGS.map((log, i) => {
                      const sev = levelToSeverity(log.rule.level);
                      const ts = new Date(log.timestamp);
                      return (
                        <tr
                          key={log.wazuh_id}
                          style={{
                            borderBottom: `1px solid ${COLORS.border}30`,
                            cursor: "pointer",
                            background: i % 2 === 0 ? "transparent" : `${COLORS.bgCardAlt}60`,
                            transition: "background 0.15s",
                          }}
                          onClick={() => setSelected(logToAlert(log, 100 + i))}
                          onMouseEnter={e => e.currentTarget.style.background = COLORS.accentGlow}
                          onMouseLeave={e => e.currentTarget.style.background = i % 2 === 0 ? "transparent" : `${COLORS.bgCardAlt}60`}
                        >
                          <td style={{ padding: "9px 14px", color: COLORS.textDim, whiteSpace: "nowrap", fontSize: 9 }}>
                            {ts.toLocaleString("en-PK", { hour12: false, timeZone: "Asia/Karachi" })}
                          </td>
                          <td style={{ padding: "9px 14px", color: COLORS.accent, whiteSpace: "nowrap" }}>{log.rule.id}</td>
                          <td style={{ padding: "9px 14px", textAlign: "center" }}>
                            <span style={{
                              display: "inline-block", width: 22, height: 22, lineHeight: "22px", textAlign: "center",
                              background: `${severityColor(sev)}18`, border: `1px solid ${severityColor(sev)}60`,
                              color: severityColor(sev), fontSize: 9, fontWeight: 700,
                            }}>{log.rule.level}</span>
                          </td>
                          <td style={{ padding: "9px 14px" }}>
                            <span style={{ color: severityColor(sev), fontSize: 9, fontWeight: 700, letterSpacing: 1 }}>{sev}</span>
                          </td>
                          <td style={{ padding: "9px 14px", color: COLORS.text, maxWidth: 280, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                              title={log.rule.description}>{log.rule.description}</td>
                          <td style={{ padding: "9px 14px", color: COLORS.textDim, whiteSpace: "nowrap", fontSize: 9 }}>{log.agent.name} <span style={{ color: COLORS.muted }}>({log.agent.id})</span></td>
                          <td style={{ padding: "9px 14px", color: COLORS.textDim, fontSize: 9 }}>{log.decoder.name}</td>
                          <td style={{ padding: "9px 14px" }}>
                            <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                              {log.groups?.map(g => (
                                <span key={g} style={{ fontSize: 8, padding: "1px 5px", background: COLORS.bgCardAlt, border: `1px solid ${COLORS.border}`, color: COLORS.textDim, whiteSpace: "nowrap" }}>{g}</span>
                              ))}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>

            {/* CHARTS ROW */}
            <div className="grid-2">
              {/* ATTACKS OVER TIME */}
              <div className="card">
                <div className="card-header">
                  <div className="card-title">ATTACKS BY TYPE — 24H</div>
                  <div style={{ display: "flex", gap: 12, fontSize: 9 }}>
                    {[["Brute Force", COLORS.red], ["SQLi", COLORS.purple], ["Phishing", COLORS.yellow]].map(([l, c]) => (
                      <span key={l} style={{ color: c }}>● {l}</span>
                    ))}
                  </div>
                </div>
                <div className="card-body">
                  <ResponsiveContainer width="100%" height={180}>
                    <AreaChart data={attackData}>
                      <defs>
                        {[["bf", COLORS.red], ["sq", COLORS.purple], ["ph", COLORS.yellow]].map(([id, color]) => (
                          <linearGradient key={id} id={id} x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor={color} stopOpacity={0.3} />
                            <stop offset="95%" stopColor={color} stopOpacity={0} />
                          </linearGradient>
                        ))}
                      </defs>
                      <XAxis dataKey="name" tick={{ fill: COLORS.textDim, fontSize: 9 }} axisLine={false} tickLine={false} />
                      <YAxis tick={{ fill: COLORS.textDim, fontSize: 9 }} axisLine={false} tickLine={false} width={25} />
                      <Tooltip contentStyle={{ background: COLORS.bgCardAlt, border: `1px solid ${COLORS.border}`, fontFamily: FONT, fontSize: 10 }} />
                      <Area type="monotone" dataKey="bruteForce" stroke={COLORS.red} fill="url(#bf)" strokeWidth={2} />
                      <Area type="monotone" dataKey="sqli" stroke={COLORS.purple} fill="url(#sq)" strokeWidth={2} />
                      <Area type="monotone" dataKey="phishing" stroke={COLORS.yellow} fill="url(#ph)" strokeWidth={2} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>

              {/* PIE + ENDPOINT STATUS */}
              <div className="card">
                <div className="card-header">
                  <div className="card-title">THREAT DISTRIBUTION</div>
                </div>
                <div className="card-body" style={{ display: "flex", gap: 16, alignItems: "center" }}>
                  <ResponsiveContainer width={140} height={140}>
                    <PieChart>
                      <Pie data={threatPie} cx="50%" cy="50%" innerRadius={40} outerRadius={65} dataKey="value" stroke="none">
                        {threatPie.map((_, i) => <Cell key={i} fill={PIE_COLORS[i]} />)}
                      </Pie>
                    </PieChart>
                  </ResponsiveContainer>
                  <div className="pie-legend" style={{ flex: 1 }}>
                    {threatPie.map((d, i) => (
                      <div className="pie-legend-item" key={d.name}>
                        <div className="pie-legend-dot" style={{ background: PIE_COLORS[i] }} />
                        <span>{d.name}</span>
                        <span className="pie-legend-val">{d.value}%</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>

            {/* ENDPOINTS + NETWORK */}
            <div className="grid-2">
              {/* ENDPOINTS */}
              <div className="card">
                <div className="card-header">
                  <div className="card-title">WAZUH MANAGER & AGENTS</div>
                  <div className="card-badge" style={{ borderColor: COLORS.green, color: COLORS.green }}>18/20 ONLINE</div>
                </div>
                <div className="endpoint-list">
                  {endpoints.map((ep, i) => (
                    <div className="endpoint-row" key={i} style={i === 0 ? { border: `1px solid ${COLORS.accent}40`, background: COLORS.accentGlow } : {}}>
                      <div
                        className="ep-status-dot"
                        style={{
                          background: epStatusColor(ep.status),
                          boxShadow: `0 0 6px ${epStatusGlow(ep.status)}`,
                          animation: ep.status === "ACTIVE" ? "pulse 2s infinite" : "none",
                        }}
                      />
                      <div className="ep-name">{ep.name}</div>
                      {ep.version && <div className="ep-meta">v{ep.version}</div>}
                      {ep.last && <div className="ep-meta">{ep.last}</div>}
                      {ep.uptime && <div className="ep-meta">{ep.uptime}</div>}
                      <div
                        className="ep-badge"
                        style={{
                          color: epStatusColor(ep.status),
                          background: ep.status === "ACTIVE" ? COLORS.greenGlow : ep.status === "WARNING" ? "rgba(255,208,96,.08)" : "transparent",
                          border: `1px solid ${epStatusColor(ep.status)}40`,
                        }}
                      >
                        {ep.status}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* NETWORK MAP */}
              <div className="card">
                <div className="card-header">
                  <div className="card-title">NETWORK TOPOLOGY</div>
                  <div style={{ fontSize: 9, color: COLORS.textDim, letterSpacing: 1 }}>SIMPLIFIED VIEW</div>
                </div>
                <div className="card-body" style={{ padding: 12 }}>
                  <svg className="network-svg" viewBox="0 0 100 100" preserveAspectRatio="xMidYMid meet">
                    {/* Edges */}
                    {networkEdges.map(([a, b], i) => {
                      const na = networkNodes.find(n => n.id === a);
                      const nb = networkNodes.find(n => n.id === b);
                      return (
                        <line
                          key={i}
                          x1={na.x} y1={na.y} x2={nb.x} y2={nb.y}
                          stroke={nb.alert ? COLORS.red : COLORS.border}
                          strokeWidth="0.4"
                          strokeDasharray={nb.warn ? "2,1" : "none"}
                          opacity={0.7}
                        />
                      );
                    })}
                    {/* Nodes */}
                    {networkNodes.map(n => {
                      const color = n.type === "external" ? COLORS.red : n.alert ? COLORS.red : n.warn ? COLORS.yellow : n.type === "fw" ? COLORS.accent : COLORS.green;
                      return (
                        <g key={n.id}>
                          <circle cx={n.x} cy={n.y} r={n.type === "fw" ? 4.5 : 3} fill={COLORS.bgCard} stroke={color} strokeWidth="0.8" />
                          {(n.alert || n.warn) && (
                            <circle cx={n.x} cy={n.y} r={n.type === "fw" ? 6 : 4.5} fill="none" stroke={color} strokeWidth="0.3" opacity={0.4} />
                          )}
                          <circle cx={n.x} cy={n.y} r={n.type === "fw" ? 2 : 1.2} fill={color} opacity={0.8} />
                          <text x={n.x} y={n.y + 7} textAnchor="middle" fill={COLORS.textDim} fontSize="3.5" fontFamily={FONT}>{n.label}</text>
                        </g>
                      );
                    })}
                  </svg>
                  <div style={{ display: "flex", gap: 16, marginTop: 4, justifyContent: "center" }}>
                    {[["Active", COLORS.green], ["Alert", COLORS.red], ["Warning", COLORS.yellow], ["Firewall", COLORS.accent]].map(([l, c]) => (
                      <div key={l} style={{ display: "flex", alignItems: "center", gap: 4, fontSize: 9, color: COLORS.textDim }}>
                        <div style={{ width: 6, height: 6, borderRadius: "50%", background: c }} />
                        {l}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}
