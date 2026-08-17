import { useState, useEffect, useRef, useCallback } from "react";
import { LineChart, Line, AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, BarChart, Bar, Cell } from "recharts";

// ── Design tokens ──
const C = {
  bg:       "#060D14",
  panel:    "#0B1520",
  border:   "#0E2235",
  accent:   "#00C896",
  red:      "#FF3D57",
  amber:    "#FFB020",
  blue:     "#3D9EFF",
  purple:   "#9B6DFF",
  muted:    "#3A5068",
  text:     "#C8D8E8",
  dim:      "#4A6278",
  white:    "#F0F8FF",
};

const ACTION_META = {
  LOG:        { color: C.muted,  icon: "📋", label: "LOG" },
  QUARANTAINE:{ color: C.amber,  icon: "⚠️",  label: "QUARANTAINE" },
  BAN:        { color: C.red,    icon: "🚫", label: "BAN IP" },
  HONEYPOT:   { color: C.blue,   icon: "🍯", label: "HONEYPOT" },
};

// ── Composants UI ──
function Panel({ children, className = "", style = {} }) {
  return (
    <div style={{
      background: C.panel, border: `1px solid ${C.border}`,
      borderRadius: 10, padding: 16, ...style
    }} className={className}>
      {children}
    </div>
  );
}

function Badge({ color, children }) {
  return (
    <span style={{
      background: color + "22", color, border: `1px solid ${color}44`,
      borderRadius: 4, padding: "2px 8px", fontSize: 11,
      fontFamily: "monospace", fontWeight: 700, letterSpacing: 1,
    }}>{children}</span>
  );
}

function StatusDot({ status }) {
  const colors = { online: C.accent, offline: C.red, unknown: C.muted };
  const c = colors[status] || C.muted;
  return (
    <span style={{
      display: "inline-block", width: 8, height: 8,
      borderRadius: "50%", background: c,
      boxShadow: status === "online" ? `0 0 6px ${c}` : "none",
      marginRight: 6,
    }} />
  );
}

function StatCard({ icon, label, value, color = C.accent, sub }) {
  return (
    <Panel style={{ textAlign: "center", padding: "18px 12px" }}>
      <div style={{ fontSize: 22, marginBottom: 4 }}>{icon}</div>
      <div style={{
        fontSize: 32, fontWeight: 800, color, fontFamily: "monospace",
        letterSpacing: -1, lineHeight: 1,
      }}>{value}</div>
      <div style={{ fontSize: 11, color: C.dim, marginTop: 6,
                    textTransform: "uppercase", letterSpacing: 1 }}>{label}</div>
      {sub && <div style={{ fontSize: 10, color: C.muted, marginTop: 2 }}>{sub}</div>}
    </Panel>
  );
}

// ── Composant Score en temps réel ──
function ScoreGauge({ score }) {
  const pct = Math.round(score * 100);
  const color = score >= 0.75 ? C.red : score >= 0.4 ? C.amber : C.accent;
  return (
    <div style={{ textAlign: "center", position: "relative" }}>
      <svg width={120} height={120} viewBox="0 0 120 120">
        <circle cx={60} cy={60} r={50} fill="none"
          stroke={C.border} strokeWidth={10} />
        <circle cx={60} cy={60} r={50} fill="none"
          stroke={color} strokeWidth={10}
          strokeDasharray={`${pct * 3.14} 314`}
          strokeLinecap="round"
          transform="rotate(-90 60 60)"
          style={{ filter: `drop-shadow(0 0 6px ${color})`, transition: "all 0.5s" }}
        />
        <text x={60} y={65} textAnchor="middle"
          fill={color} fontSize={20} fontWeight={800} fontFamily="monospace">
          {pct}%
        </text>
      </svg>
      <div style={{ fontSize: 11, color: C.dim, marginTop: -8, letterSpacing: 1 }}>
        SCORE NSA
      </div>
    </div>
  );
}

// ── Flux réseau en temps réel ──
function FlowRow({ flow }) {
  const color = flow.level === "critical" ? C.red
              : flow.level === "warning"  ? C.amber
              : C.dim;
  return (
    <div style={{
      display: "flex", alignItems: "center", gap: 8,
      padding: "5px 8px", borderRadius: 5,
      background: flow.level !== "normal" ? color + "11" : "transparent",
      borderLeft: `2px solid ${color}`,
      fontSize: 11, fontFamily: "monospace", color: C.text,
      marginBottom: 3,
    }}>
      <span style={{ color: C.dim, minWidth: 60 }}>
        {flow.ts?.slice(11, 19)}
      </span>
      <span style={{ color, minWidth: 100 }}>{flow.src}</span>
      <span style={{ color: C.dim }}>→</span>
      <span style={{ color: C.text, minWidth: 130 }}>{flow.dst}</span>
      <Badge color={color}>{flow.proto}</Badge>
      <span style={{ color: C.dim }}>pkts={flow.pkts}</span>
      <span style={{ color, marginLeft: "auto", fontWeight: 700 }}>
        {(flow.score * 100).toFixed(0)}%
      </span>
    </div>
  );
}

// ── Alerte Sentinel ──
function AlertRow({ alert }) {
  const meta = ACTION_META[alert.action] || ACTION_META.LOG;
  return (
    <div style={{
      display: "flex", alignItems: "center", gap: 10,
      padding: "8px 12px", borderRadius: 6, marginBottom: 5,
      background: meta.color + "15",
      border: `1px solid ${meta.color}33`,
    }}>
      <span style={{ fontSize: 16 }}>{meta.icon}</span>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <Badge color={meta.color}>{meta.label}</Badge>
          <span style={{ fontSize: 11, color: C.dim }}>
            {alert.ts?.slice(11, 19)}
          </span>
        </div>
        <div style={{ fontSize: 12, color: C.text, marginTop: 2,
                      fontFamily: "monospace" }}>
          {alert.src_ip} → {alert.dst_ip}:{alert.dport}
        </div>
      </div>
      <div style={{ textAlign: "right" }}>
        <div style={{ fontSize: 13, fontWeight: 800, color: meta.color,
                      fontFamily: "monospace" }}>
          {(alert.score * 100).toFixed(0)}%
        </div>
        <div style={{ fontSize: 10, color: C.dim }}>{alert.pkts} pkts</div>
      </div>
    </div>
  );
}

// ── Module Status ──
function ModuleStatus({ modules }) {
  const mods = [
    { key: "capture",  label: "Capture Bridge", icon: "📡" },
    { key: "aisp",     label: "AISP / OCSVM",   icon: "🧠" },
    { key: "sentinel", label: "Neuro-Sentinel",  icon: "🛡️"  },
    { key: "alerts",   label: "Alert Manager",  icon: "🔔" },
  ];
  return (
    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
      {mods.map(m => {
        const mod = modules?.[m.key] || {};
        return (
          <div key={m.key} style={{
            flex: 1, minWidth: 140,
            background: C.bg, border: `1px solid ${C.border}`,
            borderRadius: 8, padding: "10px 14px",
            display: "flex", alignItems: "center", gap: 8,
          }}>
            <span style={{ fontSize: 18 }}>{m.icon}</span>
            <div>
              <div style={{ fontSize: 12, color: C.text, fontWeight: 600 }}>
                {m.label}
              </div>
              <div style={{ fontSize: 10, color: C.dim, display: "flex",
                            alignItems: "center" }}>
                <StatusDot status={mod.status || "unknown"} />
                {mod.status === "online" ? "En ligne" :
                 mod.status === "offline" ? "Hors ligne" : "En attente"}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}

// ── IP Blacklist ──
function IPList({ ips, color, icon, label }) {
  return (
    <div>
      <div style={{ fontSize: 11, color: C.dim, marginBottom: 8,
                    textTransform: "uppercase", letterSpacing: 1 }}>
        {icon} {label} ({ips.length})
      </div>
      <div style={{ maxHeight: 140, overflowY: "auto" }}>
        {ips.length === 0 ? (
          <div style={{ fontSize: 11, color: C.dim, fontStyle: "italic" }}>
            Aucune IP pour l'instant
          </div>
        ) : ips.map((ip, i) => (
          <div key={i} style={{
            display: "flex", alignItems: "center", gap: 6,
            padding: "3px 8px", borderRadius: 4, marginBottom: 2,
            background: color + "11", fontSize: 12,
            fontFamily: "monospace", color,
          }}>
            <span style={{ width: 6, height: 6, borderRadius: "50%",
                           background: color, flexShrink: 0 }} />
            {ip}
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Application principale ──
export default function HydraDashboard() {
  const [connected, setConnected] = useState(false);
  const [stats, setStats] = useState({
    total_flows: 0, total_alerts: 0,
    bans: 0, honeypots: 0, quarantines: 0, logs_only: 0,
  });
  const [flows,      setFlows]      = useState([]);
  const [alerts,     setAlerts]     = useState([]);
  const [scores,     setScores]     = useState([]);
  const [bannedIPs,  setBannedIPs]  = useState([]);
  const [honeypotIPs,setHoneypotIPs]= useState([]);
  const [modules,    setModules]    = useState({});
  const [lastScore,  setLastScore]  = useState(0);
  const [activeTab,  setActiveTab]  = useState("overview");

  const wsRef = useRef(null);

  const connect = useCallback(() => {
    // En mode démo (pas de vrai WebSocket), simuler des données
    // Pour production : ws://TON_SERVEUR:8888/ws
    const WS_URL = typeof window !== "undefined" && window.HYDRA_WS_URL
      ? window.HYDRA_WS_URL
      : null;

    if (!WS_URL) {
      // Mode démo — simuler un flux de données
      setConnected(false);
      simulateData();
      return;
    }

    const ws = new WebSocket(WS_URL);
    wsRef.current = ws;

    ws.onopen = () => setConnected(true);
    ws.onclose = () => {
      setConnected(false);
      setTimeout(connect, 3000);
    };

    ws.onmessage = (evt) => {
      const msg = JSON.parse(evt.data);
      handleMessage(msg);
    };
  }, []);

  function handleMessage(msg) {
    if (msg.stats)       setStats(s => ({ ...s, ...msg.stats }));
    if (msg.modules)     setModules(msg.modules);
    if (msg.banned_ips)  setBannedIPs(msg.banned_ips);
    if (msg.honeypot_ips)setHoneypotIPs(msg.honeypot_ips);

    if (msg.event === "init") {
      setFlows(msg.flows || []);
      setAlerts(msg.alerts || []);
      setScores(msg.scores || []);
    } else if (msg.event === "flow" && msg.data) {
      setFlows(f => [msg.data, ...f].slice(0, 100));
      setLastScore(msg.data.score);
      if (msg.scores) setScores(msg.scores);
    } else if (msg.event === "alert" && msg.data) {
      setAlerts(a => [msg.data, ...a].slice(0, 50));
      if (msg.timeline) {}
    }
  }

  // Simulation pour la démo Artifact
  function simulateData() {
    const ips = ["10.10.0.99", "10.10.0.1", "10.10.0.10", "10.10.1.10"];
    const actions = ["LOG", "BAN", "HONEYPOT", "QUARANTAINE"];
    let tick = 0;

    setModules({
      capture:  { status: "online" },
      aisp:     { status: "online" },
      sentinel: { status: "online" },
      alerts:   { status: "online" },
    });

    // Données initiales
    const initFlows = Array.from({ length: 15 }, (_, i) => ({
      type: "flow", ts: new Date(Date.now() - i * 3000).toISOString(),
      src: ips[i % ips.length], dst: `10.10.0.10:${8080 + i}`,
      proto: "TCP", pkts: Math.floor(Math.random() * 100) + 1,
      score: Math.random() * 0.3,
      level: "normal",
    }));
    setFlows(initFlows);

    const initScores = Array.from({ length: 20 }, (_, i) => ({
      t: new Date(Date.now() - (20 - i) * 2000).toISOString(),
      score: Math.random() * 0.3, ip: "10.10.0.1",
    }));
    setScores(initScores);

    setStats({
      total_flows: 1247, total_alerts: 23,
      bans: 8, honeypots: 5, quarantines: 7, logs_only: 3,
    });
    setBannedIPs(["10.10.0.99", "192.168.5.23"]);
    setHoneypotIPs(["10.10.0.99"]);

    // Simuler une attaque après 3 secondes
    setTimeout(() => {
      const interval = setInterval(() => {
        tick++;
        const isAttack = tick > 3;
        const score = isAttack
          ? Math.min(0.3 + tick * 0.08, 1.0)
          : Math.random() * 0.15;
        const srcIp = isAttack ? "10.10.0.99" : ips[tick % ips.length];

        const flow = {
          type: "flow", ts: new Date().toISOString(),
          src: srcIp,
          dst: `10.10.0.10:${[8080,443,22,3306][tick%4]}`,
          proto: "TCP", pkts: isAttack ? tick * 12 : Math.floor(Math.random()*5)+1,
          score, level: score >= 0.75 ? "critical" : score >= 0.4 ? "warning" : "normal",
        };

        setFlows(f => [flow, ...f].slice(0, 100));
        setLastScore(score);
        setScores(s => [...s, { t: new Date().toISOString(), score, ip: srcIp }].slice(-40));
        setStats(s => ({ ...s, total_flows: s.total_flows + 1 }));

        if (isAttack && score >= 0.4 && tick % 4 === 0) {
          const action = score >= 0.75 ? "BAN" : score >= 0.6 ? "HONEYPOT" : "QUARANTAINE";
          const alert = {
            type: "alert", ts: new Date().toISOString(),
            src_ip: srcIp, dst_ip: "10.10.0.10",
            action, score, pkts: tick * 12,
            proto: "TCP", dport: 8080,
            color: ACTION_META[action]?.color || C.muted,
          };
          setAlerts(a => [alert, ...a].slice(0, 50));
          setStats(s => ({
            ...s, total_alerts: s.total_alerts + 1,
            bans: action === "BAN" ? s.bans + 1 : s.bans,
            honeypots: action === "HONEYPOT" ? s.honeypots + 1 : s.honeypots,
            quarantines: action === "QUARANTAINE" ? s.quarantines + 1 : s.quarantines,
          }));
          if (action === "BAN") setBannedIPs(b => [...new Set([srcIp, ...b])]);
          if (action === "HONEYPOT") setHoneypotIPs(b => [...new Set([srcIp, ...b])]);
        }

        if (tick >= 20) { clearInterval(interval); tick = 0; setTimeout(() => simulateData(), 5000); }
      }, 800);
    }, 3000);
  }

  useEffect(() => { connect(); }, []);

  const tabs = [
    { id: "overview",  label: "Vue d'ensemble" },
    { id: "flows",     label: "Flux réseau" },
    { id: "alerts",    label: "Alertes" },
    { id: "ips",       label: "IPs bloquées" },
  ];

  const actionColors = [C.muted, C.amber, C.red, C.blue];
  const actionLabels = ["LOG", "QUARANTAINE", "BAN", "HONEYPOT"];
  const barData = [
    { name: "LOG",    value: stats.logs_only },
    { name: "QUAR.",  value: stats.quarantines },
    { name: "BAN",    value: stats.bans },
    { name: "HONEY.", value: stats.honeypots },
  ];

  return (
    <div style={{
      background: C.bg, minHeight: "100vh", color: C.text,
      fontFamily: "'Inter', 'Segoe UI', system-ui, sans-serif",
      fontSize: 13,
    }}>

      {/* ── Header ── */}
      <div style={{
        background: C.panel, borderBottom: `1px solid ${C.border}`,
        padding: "0 24px", display: "flex", alignItems: "center",
        height: 56, gap: 16, position: "sticky", top: 0, zIndex: 100,
      }}>
        {/* Logo */}
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div style={{
            width: 32, height: 32, borderRadius: 8,
            background: `linear-gradient(135deg, ${C.accent}, #008060)`,
            display: "flex", alignItems: "center", justifyContent: "center",
            fontSize: 16, fontWeight: 900, color: "#000",
          }}>H</div>
          <div>
            <div style={{ fontWeight: 800, fontSize: 15, color: C.white,
                          letterSpacing: -0.5 }}>HYDRA-OS</div>
            <div style={{ fontSize: 10, color: C.dim, letterSpacing: 1,
                          textTransform: "uppercase" }}>Neuro-Sentinel</div>
          </div>
        </div>

        {/* Tabs */}
        <div style={{ display: "flex", gap: 2, marginLeft: 16 }}>
          {tabs.map(t => (
            <button key={t.id} onClick={() => setActiveTab(t.id)} style={{
              background: activeTab === t.id ? C.accent + "22" : "transparent",
              border: activeTab === t.id ? `1px solid ${C.accent}44` : "1px solid transparent",
              color: activeTab === t.id ? C.accent : C.dim,
              borderRadius: 6, padding: "5px 14px", cursor: "pointer",
              fontSize: 12, fontWeight: activeTab === t.id ? 700 : 400,
              transition: "all 0.15s",
            }}>{t.label}</button>
          ))}
        </div>

        {/* Status connexion */}
        <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 8 }}>
          <StatusDot status={connected ? "online" : "offline"} />
          <span style={{ fontSize: 11, color: C.dim }}>
            {connected ? "Connecté au serveur" : "Mode démo"}
          </span>
          <div style={{
            background: C.accent + "11", border: `1px solid ${C.accent}33`,
            borderRadius: 4, padding: "2px 8px", fontSize: 10,
            color: C.accent, fontFamily: "monospace", letterSpacing: 1,
          }}>LIVE</div>
        </div>
      </div>

      {/* ── Contenu ── */}
      <div style={{ padding: 20, maxWidth: 1400, margin: "0 auto" }}>

        {/* ── VUE D'ENSEMBLE ── */}
        {activeTab === "overview" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>

            {/* Status modules */}
            <ModuleStatus modules={modules} />

            {/* Stats principales */}
            <div style={{ display: "grid",
                          gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))",
                          gap: 12 }}>
              <StatCard icon="🌊" label="Flux total"   value={stats.total_flows.toLocaleString()} color={C.accent} />
              <StatCard icon="⚡" label="Alertes"      value={stats.total_alerts} color={C.amber} />
              <StatCard icon="🚫" label="IPs bannies"  value={stats.bans}         color={C.red} />
              <StatCard icon="🍯" label="Honeypots"    value={stats.honeypots}    color={C.blue} />
              <StatCard icon="⚠️" label="Quarantaines" value={stats.quarantines}  color={C.amber} />
            </div>

            {/* Graphiques */}
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 280px", gap: 16 }}>

              {/* Score NSA en temps réel */}
              <Panel>
                <div style={{ fontSize: 11, color: C.dim, marginBottom: 12,
                              textTransform: "uppercase", letterSpacing: 1 }}>
                  Score d'anomalie — temps réel
                </div>
                <ResponsiveContainer width="100%" height={160}>
                  <AreaChart data={scores.slice(-30)}>
                    <defs>
                      <linearGradient id="scoreGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%"  stopColor={C.accent} stopOpacity={0.3} />
                        <stop offset="95%" stopColor={C.accent} stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <XAxis dataKey="t" hide />
                    <YAxis domain={[0, 1]} hide />
                    <Tooltip
                      contentStyle={{ background: C.panel, border: `1px solid ${C.border}`,
                                      borderRadius: 6, fontSize: 11 }}
                      formatter={(v) => [`${(v * 100).toFixed(1)}%`, "Score NSA"]}
                    />
                    <Area type="monotone" dataKey="score"
                      stroke={C.accent} strokeWidth={2}
                      fill="url(#scoreGrad)"
                      dot={false} animationDuration={300}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </Panel>

              {/* Distribution des actions */}
              <Panel>
                <div style={{ fontSize: 11, color: C.dim, marginBottom: 12,
                              textTransform: "uppercase", letterSpacing: 1 }}>
                  Distribution des actions défensives
                </div>
                <ResponsiveContainer width="100%" height={160}>
                  <BarChart data={barData} barSize={32}>
                    <XAxis dataKey="name" tick={{ fill: C.dim, fontSize: 10 }}
                           axisLine={false} tickLine={false} />
                    <YAxis hide />
                    <Tooltip
                      contentStyle={{ background: C.panel, border: `1px solid ${C.border}`,
                                      borderRadius: 6, fontSize: 11 }}
                    />
                    <Bar dataKey="value" radius={[4,4,0,0]}>
                      {barData.map((_, i) => (
                        <Cell key={i} fill={actionColors[i]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </Panel>

              {/* Jauge score courant */}
              <Panel style={{ display: "flex", flexDirection: "column",
                              alignItems: "center", justifyContent: "center", gap: 12 }}>
                <ScoreGauge score={lastScore} />
                <div style={{ textAlign: "center" }}>
                  <div style={{
                    fontSize: 12, fontWeight: 700,
                    color: lastScore >= 0.75 ? C.red
                         : lastScore >= 0.4  ? C.amber : C.accent,
                  }}>
                    {lastScore >= 0.75 ? "🚨 CRITIQUE"
                   : lastScore >= 0.4  ? "⚠️ SUSPECT"
                   : "✅ NORMAL"}
                  </div>
                  <div style={{ fontSize: 10, color: C.dim, marginTop: 4 }}>
                    Dernier flux analysé
                  </div>
                </div>
              </Panel>
            </div>

            {/* Dernières alertes */}
            <Panel>
              <div style={{ fontSize: 11, color: C.dim, marginBottom: 12,
                            textTransform: "uppercase", letterSpacing: 1 }}>
                🛡️ Dernières décisions Neuro-Sentinel
              </div>
              {alerts.length === 0 ? (
                <div style={{ color: C.dim, fontSize: 12, fontStyle: "italic",
                              textAlign: "center", padding: 24 }}>
                  En attente d'événements...
                </div>
              ) : alerts.slice(0, 5).map((a, i) => (
                <AlertRow key={i} alert={a} />
              ))}
            </Panel>
          </div>
        )}

        {/* ── FLUX RÉSEAU ── */}
        {activeTab === "flows" && (
          <Panel>
            <div style={{ fontSize: 11, color: C.dim, marginBottom: 12,
                          textTransform: "uppercase", letterSpacing: 1 }}>
              📡 Flux réseau en temps réel — br-09e81cc0d61c
            </div>
            <div style={{ display: "flex", gap: 6, marginBottom: 12, flexWrap: "wrap" }}>
              {["normal", "warning", "critical"].map(l => (
                <span key={l} style={{
                  fontSize: 10, padding: "2px 8px", borderRadius: 4,
                  background: (l === "critical" ? C.red : l === "warning" ? C.amber : C.muted) + "22",
                  color: l === "critical" ? C.red : l === "warning" ? C.amber : C.muted,
                  border: `1px solid ${(l === "critical" ? C.red : l === "warning" ? C.amber : C.muted)}44`,
                }}>
                  {l === "critical" ? "🚨" : l === "warning" ? "⚠️" : "✅"} {l.toUpperCase()}
                </span>
              ))}
              <span style={{ fontSize: 10, color: C.dim, marginLeft: "auto" }}>
                {flows.length} flux en mémoire
              </span>
            </div>
            <div style={{ maxHeight: "calc(100vh - 220px)", overflowY: "auto" }}>
              {flows.map((f, i) => <FlowRow key={i} flow={f} />)}
            </div>
          </Panel>
        )}

        {/* ── ALERTES ── */}
        {activeTab === "alerts" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <Panel>
              <div style={{ fontSize: 11, color: C.dim, marginBottom: 12,
                            textTransform: "uppercase", letterSpacing: 1 }}>
                ⚡ Historique des alertes Neuro-Sentinel
              </div>
              {alerts.length === 0 ? (
                <div style={{ color: C.dim, fontSize: 12, fontStyle: "italic",
                              textAlign: "center", padding: 40 }}>
                  Aucune alerte pour l'instant — le système surveille...
                </div>
              ) : (
                <div style={{ maxHeight: "calc(100vh - 200px)", overflowY: "auto" }}>
                  {alerts.map((a, i) => <AlertRow key={i} alert={a} />)}
                </div>
              )}
            </Panel>
          </div>
        )}

        {/* ── IPs BLOQUÉES ── */}
        {activeTab === "ips" && (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
            <Panel>
              <IPList ips={bannedIPs}   color={C.red}  icon="🚫"
                      label="IPs bannies (iptables DROP)" />
            </Panel>
            <Panel>
              <IPList ips={honeypotIPs} color={C.blue} icon="🍯"
                      label="IPs redirigées vers honeypot" />
            </Panel>
            <Panel style={{ gridColumn: "1 / -1" }}>
              <div style={{ fontSize: 11, color: C.dim, marginBottom: 12,
                            textTransform: "uppercase", letterSpacing: 1 }}>
                📊 Résumé de la protection active
              </div>
              <div style={{ display: "grid",
                            gridTemplateColumns: "repeat(4, 1fr)", gap: 12 }}>
                {[
                  { label: "Total flux analysés", value: stats.total_flows, color: C.accent },
                  { label: "Actions défensives", value: stats.total_alerts, color: C.amber },
                  { label: "Taux de blocage",
                    value: stats.total_alerts > 0
                      ? `${Math.round(((stats.bans + stats.honeypots) / stats.total_alerts) * 100)}%`
                      : "0%",
                    color: C.red },
                  { label: "IPs sous surveillance",
                    value: bannedIPs.length + honeypotIPs.length,
                    color: C.blue },
                ].map((s, i) => (
                  <div key={i} style={{
                    background: C.bg, borderRadius: 8, padding: 14, textAlign: "center",
                    border: `1px solid ${C.border}`,
                  }}>
                    <div style={{ fontSize: 28, fontWeight: 800, color: s.color,
                                  fontFamily: "monospace" }}>{s.value}</div>
                    <div style={{ fontSize: 10, color: C.dim, marginTop: 4,
                                  textTransform: "uppercase", letterSpacing: 1 }}>
                      {s.label}
                    </div>
                  </div>
                ))}
              </div>
            </Panel>
          </div>
        )}

      </div>

      {/* ── Footer ── */}
      <div style={{
        borderTop: `1px solid ${C.border}`, padding: "10px 24px",
        display: "flex", alignItems: "center", justifyContent: "space-between",
        fontSize: 10, color: C.dim,
      }}>
        <span>HYDRA-OS Neuro-Sentinel — IP Net Institute of Technology, Lomé</span>
        <span style={{ fontFamily: "monospace" }}>
          Réseau : 10.10.0.0/24 DMZ | 10.10.1.0/24 LAN
        </span>
      </div>
    </div>
  );
}
