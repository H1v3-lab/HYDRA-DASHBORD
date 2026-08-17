#!/usr/bin/env python3
"""
HYDRA-OS Dashboard — Backend FastAPI + WebSocket
Agrège tous les canaux Redis et les diffuse en temps réel
"""
import json, asyncio, time
from datetime import datetime
from collections import defaultdict, deque
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
import redis.asyncio as aioredis

app = FastAPI(title="HYDRA-OS Dashboard API")
app.add_middleware(CORSMiddleware, allow_origins=["*"],
                   allow_methods=["*"], allow_headers=["*"])

REDIS_URL = "redis://localhost:6379"

# ── État global en mémoire ──
state = {
    "flows":      deque(maxlen=200),
    "alerts":     deque(maxlen=100),
    "banned_ips": set(),
    "honeypot_ips": set(),
    "stats": {
        "total_flows": 0,
        "total_alerts": 0,
        "bans": 0,
        "honeypots": 0,
        "quarantines": 0,
        "logs_only": 0,
    },
    "scores":     deque(maxlen=60),   # historique scores
    "timeline":   deque(maxlen=50),   # events pour timeline
    "modules": {
        "capture":  {"status": "unknown", "last_seen": None},
        "aisp":     {"status": "unknown", "last_seen": None},
        "sentinel": {"status": "unknown", "last_seen": None},
        "alerts":   {"status": "unknown", "last_seen": None},
    }
}

clients: list[WebSocket] = []

ACTION_MAP = {0: "LOG", 1: "QUARANTAINE", 2: "BAN", 3: "HONEYPOT"}
ACTION_COLOR = {0: "#5B6B79", 1: "#E0A800", 2: "#C44536", 3: "#3498DB"}

async def broadcast(msg: dict):
    dead = []
    for ws in clients:
        try:
            await ws.send_json(msg)
        except Exception:
            dead.append(ws)
    for ws in dead:
        clients.remove(ws)

async def redis_listener():
    """Écoute tous les canaux Redis et met à jour l'état global."""
    r = await aioredis.from_url(REDIS_URL)
    pubsub = r.pubsub()
    await pubsub.subscribe(
        "hydra_flows", "oracle_logs",
        "neural_deception", "hydra_flows_enriched"
    )

    async for message in pubsub.listen():
        if message["type"] != "message":
            continue
        try:
            channel = message["channel"].decode()
            data    = json.loads(message["data"])
            now     = datetime.now().isoformat()

            # ── Flows réseau (capture_bridge + aisp) ──
            if channel in ("hydra_flows", "hydra_flows_enriched"):
                flow = data.get("flow", data)
                src  = flow.get("saddr", "?")
                dst  = flow.get("daddr", "?")
                score = float(flow.get("score_nsa", 0))
                pkts  = int(flow.get("pkts", 0))
                proto = flow.get("proto", "tcp").upper()
                dport = int(flow.get("dport", 0))

                state["stats"]["total_flows"] += 1
                state["scores"].append({
                    "t": now, "score": score, "ip": src
                })

                # Statut module capture
                state["modules"]["capture"]["status"]    = "online"
                state["modules"]["capture"]["last_seen"] = now
                if score > 0:
                    state["modules"]["aisp"]["status"]    = "online"
                    state["modules"]["aisp"]["last_seen"] = now

                flow_event = {
                    "type":  "flow",
                    "ts":    now,
                    "src":   src,
                    "dst":   f"{dst}:{dport}",
                    "proto": proto,
                    "pkts":  pkts,
                    "score": score,
                    "level": (
                        "critical" if score >= 0.75 else
                        "warning"  if score >= 0.4  else
                        "normal"
                    )
                }
                state["flows"].append(flow_event)
                await broadcast({"event": "flow", "data": flow_event,
                                  "stats": dict(state["stats"]),
                                  "scores": list(state["scores"])[-20:]})

            # ── Décisions Neuro-Sentinel (oracle_logs) ──
            elif channel == "oracle_logs":
                action  = int(data.get("action", 0))
                src_ip  = data.get("src_ip", "?")
                score   = float(data.get("score_nsa", 0))
                label   = ACTION_MAP.get(action, "UNKNOWN")
                color   = ACTION_COLOR.get(action, "#888")

                state["stats"]["total_alerts"] += 1
                state["modules"]["sentinel"]["status"]    = "online"
                state["modules"]["sentinel"]["last_seen"] = now

                if action == 2:
                    state["stats"]["bans"] += 1
                    state["banned_ips"].add(src_ip)
                elif action == 3:
                    state["stats"]["honeypots"] += 1
                    state["honeypot_ips"].add(src_ip)
                elif action == 1:
                    state["stats"]["quarantines"] += 1
                elif action == 0:
                    state["stats"]["logs_only"] += 1

                alert_event = {
                    "type":   "alert",
                    "ts":     now,
                    "src_ip": src_ip,
                    "dst_ip": data.get("dst_ip", "?"),
                    "action": label,
                    "color":  color,
                    "score":  score,
                    "pkts":   int(data.get("pkts", 0)),
                    "proto":  data.get("proto", "tcp").upper(),
                    "dport":  int(data.get("dport", 0)),
                }
                state["alerts"].append(alert_event)
                state["timeline"].append(alert_event)

                await broadcast({
                    "event":      "alert",
                    "data":       alert_event,
                    "stats":      dict(state["stats"]),
                    "banned_ips": list(state["banned_ips"]),
                    "honeypot_ips": list(state["honeypot_ips"]),
                    "timeline":   list(state["timeline"])[-20:],
                })

            # ── Honeypot Neural-Deception ──
            elif channel == "neural_deception":
                src = data.get("src_ip", "?")
                ev  = {
                    "type":      "deception",
                    "ts":        now,
                    "src_ip":    src,
                    "redirected": data.get("redirected", False),
                }
                await broadcast({"event": "deception", "data": ev})

        except Exception as e:
            print(f"[WS] Erreur listener : {e}")

@app.on_event("startup")
async def startup():
    asyncio.create_task(redis_listener())
    print("[HYDRA-OS] Dashboard backend démarré")

@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    clients.append(ws)
    # Envoyer l'état initial
    await ws.send_json({
        "event": "init",
        "stats":       dict(state["stats"]),
        "alerts":      list(state["alerts"])[-30:],
        "flows":       list(state["flows"])[-30:],
        "banned_ips":  list(state["banned_ips"]),
        "honeypot_ips":list(state["honeypot_ips"]),
        "timeline":    list(state["timeline"])[-20:],
        "scores":      list(state["scores"])[-20:],
        "modules":     state["modules"],
    })
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        clients.remove(ws)

@app.get("/api/state")
async def get_state():
    return {
        "stats":       dict(state["stats"]),
        "alerts":      list(state["alerts"])[-50:],
        "banned_ips":  list(state["banned_ips"]),
        "honeypot_ips":list(state["honeypot_ips"]),
        "modules":     state["modules"],
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8888, log_level="warning")
