#!/usr/bin/env python3
"""
Live attack-detection dashboard for the AD Threat Detection project.

Run this on wazuh-siem (the Wazuh manager host). It tails the manager's own
alerts.json in real time, filters for this project's rule IDs (core-4,
CVE-extension and the ML/adserve rule), and serves a live-updating dashboard
over HTTP so you can watch detections appear as attacks happen - no manual
refresh, no re-running score scripts after the fact.

Fully self-contained (no CDN / external assets) since wazuh-siem has no
internet access.

Usage:
    pip3 install flask
    sudo python3 app.py --alerts-file /var/ossec/logs/alerts/alerts.json --port 5000

Then open http://<wazuh-siem-ip>:5000 in a browser (e.g. from Kali, since
it's on the same lab network).
"""

import argparse
import json
import os
import threading
import time
from collections import deque
from datetime import datetime, timezone

from flask import Flask, jsonify, render_template_string

# ----------------------------------------------------------------------
# Rule map - edit this to match your local_rules.xml exactly.
# Anything not listed here still shows up, labeled "Unmapped rule <id>".
# icon is a plain text tag so nothing needs loading from the internet.
# ----------------------------------------------------------------------
RULE_MAP = {
    100510: {"attack": "AS-REP Roasting", "severity": "high", "ar": True, "icon": "AR", "icon_color": "#f0883e"},
    100511: {"attack": "Kerberoasting (base)", "severity": "medium", "ar": False, "icon": "KB", "icon_color": "#e8c547"},
    100512: {"attack": "Kerberoasting (burst, 3 in 60s)", "severity": "high", "ar": True, "icon": "KB", "icon_color": "#f0883e"},
    100513: {"attack": "Password Spray (different accounts)", "severity": "medium", "ar": False, "icon": "PS", "icon_color": "#e8c547"},
    100514: {"attack": "DCSync", "severity": "critical", "ar": True, "icon": "DS", "icon_color": "#e5484d"},
    100515: {"attack": "Password Spray (same source IP)", "severity": "medium", "ar": False, "icon": "PS", "icon_color": "#e8c547"},
    100520: {"attack": "CVE extension (unmapped)", "severity": "medium", "ar": False, "icon": "CV", "icon_color": "#e8c547"},
    100521: {"attack": "CVE extension (unmapped)", "severity": "medium", "ar": False, "icon": "CV", "icon_color": "#e8c547"},
    100522: {"attack": "CVE extension (unmapped)", "severity": "medium", "ar": False, "icon": "CV", "icon_color": "#e8c547"},
    100523: {"attack": "CVE extension (unmapped)", "severity": "medium", "ar": False, "icon": "CV", "icon_color": "#e8c547"},
    100524: {"attack": "noPac (sAMAccountName anomaly)", "severity": "high", "ar": False, "icon": "NP", "icon_color": "#f0883e"},
    100525: {"attack": "PetitPotam (pipe-based, unreliable)", "severity": "low", "ar": False, "icon": "PP", "icon_color": "#4e9fe0"},
    100526: {"attack": "Remote RPC pipe (5145)", "severity": "medium", "ar": False, "icon": "RP", "icon_color": "#e8c547"},
    100600: {"attack": "ML anomaly", "severity": "high", "ar": False, "icon": "ML", "icon_color": "#8a63d2"},
}

# Icon/color used only for rule 100600, overridden per-alert by the real
# ml_model field (see watcher_loop) so LSTM/BiLSTM/LogBERT are visibly
# distinct regardless of which browser renders the page.
MODEL_BADGES = {
    "lstm": {"icon": "LS", "icon_color": "#4e9fe0"},
    "bilstm": {"icon": "BL", "icon_color": "#3fb67f"},
    "logbert": {"icon": "LB", "icon_color": "#c084fc"},
}

DEFAULT_RULE_IDS = set(RULE_MAP.keys())

app = Flask(__name__)

EVENTS = deque(maxlen=500)
EVENTS_LOCK = threading.Lock()
STATS = {
    "total": 0,
    "by_attack": {},
    "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
    "by_source": {"rule": 0, "ml": 0},
    "ar_count": 0,
}
START_TIME = datetime.now(timezone.utc)

# Known thresholds, so the score-curve panel can draw the threshold line
# even before any alert from that model has fired. Edit to match your
# adserve startup banners if you retrain with different thresholds.
MODEL_THRESHOLDS = {"lstm": 11.064, "bilstm": 9.728, "logbert": 11.021}



def classify(rule_id: int):
    return RULE_MAP.get(
        rule_id,
        {"attack": f"Unmapped rule {rule_id}", "severity": "medium", "ar": False, "icon": "??", "icon_color": "#6b7684"},
    )


def tail_file(path: str):
    """Follow a growing JSON-lines file, like `tail -f`, surviving log rotation."""
    while not os.path.exists(path):
        print(f"[watcher] waiting for {path} to exist...")
        time.sleep(2)

    f = open(path, "r")
    f.seek(0, os.SEEK_END)
    inode = os.fstat(f.fileno()).st_ino

    while True:
        line = f.readline()
        if not line:
            try:
                if os.stat(path).st_ino != inode:
                    f.close()
                    f = open(path, "r")
                    inode = os.fstat(f.fileno()).st_ino
                    continue
            except FileNotFoundError:
                pass
            time.sleep(0.5)
            continue
        yield line


def _to_float(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def watcher_loop(alerts_file: str, rule_ids: set):
    print(f"[watcher] tailing {alerts_file} for rule IDs: {sorted(rule_ids)}")
    for line in tail_file(alerts_file):
        line = line.strip()
        if not line:
            continue
        try:
            alert = json.loads(line)
        except json.JSONDecodeError:
            continue

        rule = alert.get("rule", {})
        rule_id = rule.get("id")
        try:
            rule_id = int(rule_id)
        except (TypeError, ValueError):
            continue

        if rule_id not in rule_ids:
            continue

        info = dict(classify(rule_id))  # copy, so per-alert overrides don't mutate RULE_MAP
        agent = alert.get("agent", {})
        data = alert.get("data", {}) or {}
        win = data.get("win", {}) or {}
        eventdata = win.get("eventdata", {}) or {}

        # Rule 100600 fires for every adserve model (lstm/bilstm/logbert) using
        # the SAME rule id - the model name only shows up in the alert's own
        # data, so distinguish them here instead of trusting the static
        # RULE_MAP label (which can only describe one rule id generically).
        ml_model = data.get("ml_model")
        if rule_id == 100600 and ml_model:
            badge = MODEL_BADGES.get(ml_model, {"icon": "ML", "icon_color": "#8a63d2"})
            info["attack"] = f"ML anomaly ({ml_model.upper()})"
            info["icon"] = badge["icon"]
            info["icon_color"] = badge["icon_color"]

        target_user = (
            data.get("ml_user")
            or data.get("ml_host")
            or eventdata.get("targetUserName")
            or eventdata.get("subjectUserName")
            or eventdata.get("serviceName")
            or data.get("srcuser")
            or "unknown"
        )

        source = "ml" if rule_id == 100600 else "rule"

        # Keep the raw alert line too (truncated so one giant alert can't
        # bloat the feed) so the dashboard can show exactly what Wazuh/adserve
        # actually wrote, not just this script's summary of it.
        raw_json = json.dumps(alert, indent=2, default=str)
        if len(raw_json) > 4000:
            raw_json = raw_json[:4000] + "\n... [truncated]"

        event = {
            "received_at": datetime.now(timezone.utc).isoformat(),
            "alert_time": alert.get("timestamp"),
            "rule_id": rule_id,
            "rule_description": rule.get("description"),
            "attack": info["attack"],
            "severity": info["severity"],
            "ar_eligible": info["ar"],
            "icon": info["icon"],
            "icon_color": info.get("icon_color", "#6b7684"),
            "agent_name": agent.get("name"),
            "agent_ip": agent.get("ip"),
            "target_user": target_user,
            "source": source,
            "ml_model": ml_model,
            "ml_score": _to_float(data.get("ml_score")),
            "ml_threshold": _to_float(data.get("ml_threshold")),
            "ml_latency_ms": _to_float(data.get("ml_latency_ms")),
            "raw": raw_json,
        }

        with EVENTS_LOCK:
            EVENTS.appendleft(event)
            STATS["total"] += 1
            STATS["by_attack"][info["attack"]] = STATS["by_attack"].get(info["attack"], 0) + 1
            STATS["by_severity"][info["severity"]] = STATS["by_severity"].get(info["severity"], 0) + 1
            STATS["by_source"][source] = STATS["by_source"].get(source, 0) + 1
            if info["ar"]:
                STATS["ar_count"] += 1

        print(f"[ALERT] {event['attack']} | rule {rule_id} | user={target_user} | agent={agent.get('name')}")


@app.route("/api/alerts")
def api_alerts():
    with EVENTS_LOCK:
        return jsonify({
            "events": list(EVENTS),
            "stats": STATS,
            "server_time": datetime.now(timezone.utc).isoformat(),
            "uptime_seconds": (datetime.now(timezone.utc) - START_TIME).total_seconds(),
            "model_thresholds": MODEL_THRESHOLDS,
        })


@app.route("/")
def index():
    return render_template_string(DASHBOARD_HTML)


DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AD-SOC &mdash; Active Directory Threat Detection</title>
<style>
  :root {
    --bg: #0a0d12;
    --bg-elevated: #0f1319;
    --surface: #141922;
    --surface-2: #1a212b;
    --border: #232b36;
    --border-strong: #2d3747;
    --text: #e4e9ef;
    --text-dim: #8c97a5;
    --text-faint: #5a6572;
    --critical: #e5484d;
    --high: #f0883e;
    --medium: #e0c341;
    --low: #4e9fe0;
    --good: #3fb67f;
    --accent: #00b8a9;
    --accent-2: #8a63d2;
    --mono: ui-monospace, "SF Mono", Consolas, "Cascadia Code", monospace;
    --sans: "Segoe UI", system-ui, -apple-system, sans-serif;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; height: 100%; }
  body {
    font-family: var(--sans);
    color: var(--text);
    background: var(--bg);
    font-size: 13px;
  }
  ::-webkit-scrollbar { width: 8px; height: 8px; }
  ::-webkit-scrollbar-thumb { background: var(--border-strong); border-radius: 4px; }
  ::-webkit-scrollbar-track { background: transparent; }

  .shell { display: flex; height: 100vh; }

  /* ---------------- Sidebar ---------------- */
  .sidebar {
    width: 232px; flex-shrink: 0; background: var(--bg-elevated);
    border-right: 1px solid var(--border); display: flex; flex-direction: column;
  }
  .sidebar-brand {
    display: flex; align-items: center; gap: 10px; padding: 18px 16px;
    border-bottom: 1px solid var(--border);
  }
  .sidebar-brand .mark {
    width: 30px; height: 30px; border-radius: 6px; background: var(--surface-2);
    border: 1px solid var(--border-strong); display: flex; align-items: center; justify-content: center;
    flex-shrink: 0;
  }
  .sidebar-brand h1 { font-size: 13.5px; margin: 0; font-weight: 700; letter-spacing: .2px; }
  .sidebar-brand .sub { font-size: 10px; color: var(--text-faint); font-family: var(--mono); margin-top: 2px; }

  .sidebar-nav { flex: 1; padding: 10px 0; overflow-y: auto; }
  .nav-section-label {
    font-size: 9.5px; font-weight: 700; letter-spacing: 1.2px; color: var(--text-faint);
    text-transform: uppercase; padding: 10px 18px 6px;
  }
  .nav-item {
    display: flex; align-items: center; gap: 11px; width: 100%; text-align: left;
    padding: 9px 16px; border: none; border-left: 3px solid transparent;
    background: transparent; color: var(--text-dim); cursor: pointer;
    font-family: var(--sans); font-size: 12.8px; font-weight: 500;
    transition: background .1s ease, color .1s ease, border-color .1s ease;
  }
  .nav-item svg { width: 15px; height: 15px; flex-shrink: 0; opacity: .85; }
  .nav-item:hover { background: var(--surface); color: var(--text); }
  .nav-item.active {
    background: var(--surface-2); color: var(--text); border-left-color: var(--accent); font-weight: 700;
  }
  .nav-item .nav-badge {
    margin-left: auto; font-family: var(--mono); font-size: 10px; font-weight: 700;
    background: var(--surface); border: 1px solid var(--border-strong); color: var(--text-dim);
    padding: 1px 7px; border-radius: 99px;
  }
  .nav-item.active .nav-badge { color: var(--accent); border-color: var(--accent); }

  .sidebar-footer { border-top: 1px solid var(--border); padding: 12px 16px; }
  .sf-row { display: flex; justify-content: space-between; align-items: center; font-size: 11px; padding: 4px 0; }
  .sf-row .k { color: var(--text-faint); font-family: var(--mono); text-transform: uppercase; letter-spacing: .4px; font-size: 9.5px; }
  .sf-row .v { font-family: var(--mono); color: var(--text-dim); }
  #status { display: inline-flex; align-items: center; gap: 5px; }
  #status::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: var(--text-faint); }
  #status.live { color: var(--good); }
  #status.live::before { background: var(--good); }

  /* ---------------- Main column ---------------- */
  .main-col { flex: 1; display: flex; flex-direction: column; min-width: 0; }
  .topbar {
    height: 54px; flex-shrink: 0; display: flex; align-items: center; justify-content: space-between;
    padding: 0 24px; border-bottom: 1px solid var(--border); background: var(--bg-elevated);
  }
  .topbar-title { font-size: 15px; font-weight: 700; letter-spacing: .1px; }
  .topbar-title .crumb { color: var(--text-faint); font-weight: 400; font-size: 12px; margin-left: 10px; font-family: var(--mono); }
  .topbar-right { display: flex; align-items: center; gap: 14px; }
  .search-box {
    background: var(--surface); border: 1px solid var(--border-strong); border-radius: 5px;
    padding: 7px 12px; font-size: 12px; color: var(--text); width: 260px; font-family: var(--sans);
    outline: none;
  }
  .search-box:focus { border-color: var(--accent); }
  .search-box::placeholder { color: var(--text-faint); }
  .org-chip {
    font-family: var(--mono); font-size: 10.5px; color: var(--text-dim); background: var(--surface);
    border: 1px solid var(--border-strong); padding: 5px 10px; border-radius: 5px;
  }

  .content { flex: 1; overflow-y: auto; padding: 20px 26px 40px; }

  /* ---------------- KPI strip ---------------- */
  .kpi-strip { display: grid; grid-template-columns: repeat(6, 1fr); gap: 10px; margin-bottom: 20px; }
  .kpi-card { background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 12px 14px; }
  .kpi-card .label { font-size: 10px; color: var(--text-faint); text-transform: uppercase; letter-spacing: .7px; font-family: var(--mono); }
  .kpi-card .value { font-size: 23px; font-weight: 700; margin-top: 5px; font-family: var(--mono); }
  .kpi-card.critical .value { color: var(--critical); }
  .kpi-card.high .value { color: var(--high); }
  .kpi-card.ar .value { color: var(--good); }
  .kpi-card.total .value { color: var(--accent); }
  .kpi-card.mlc .value { color: var(--accent-2); }

  .tab-panel { display: none; }
  .tab-panel.active { display: block; animation: fade-in .15s ease; }
  @keyframes fade-in { from { opacity: 0; } to { opacity: 1; } }

  .panel { background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 16px; }
  .panel h2 {
    margin: 0 0 13px; font-size: 11.5px; color: var(--text-dim); text-transform: uppercase;
    letter-spacing: .6px; font-weight: 700; display: flex; justify-content: space-between; align-items: center;
    padding-bottom: 10px; border-bottom: 1px solid var(--border);
  }
  .panel h2 .hint { font-size: 10px; color: var(--text-faint); text-transform: none; letter-spacing: 0; font-family: var(--mono); font-weight: 400; }
  .panel-stack { display: flex; flex-direction: column; gap: 16px; }
  .mini-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 14px; }
  @media (max-width: 900px) { .mini-grid { grid-template-columns: 1fr; } .kpi-strip { grid-template-columns: repeat(3, 1fr); } }

  /* ---------------- Toast (new-detection banner) ---------------- */
  #banner {
    display: none; margin-bottom: 14px; padding: 11px 16px; border-radius: 6px;
    font-size: 13px; font-weight: 600; align-items: center; gap: 10px; font-family: var(--sans);
  }
  .sev-critical { background: rgba(229,72,77,0.10); border: 1px solid var(--critical); color: var(--critical); }
  .sev-high { background: rgba(240,136,62,0.10); border: 1px solid var(--high); color: var(--high); }
  .sev-medium { background: rgba(224,195,65,0.10); border: 1px solid var(--medium); color: var(--medium); }
  .sev-low { background: rgba(78,159,224,0.10); border: 1px solid var(--low); color: var(--low); }

  /* ---------------- Alert Queue table ---------------- */
  .table-wrap { max-height: 600px; overflow-y: auto; border: 1px solid var(--border); border-radius: 6px; }
  table.evt-table { width: 100%; border-collapse: collapse; font-size: 12.3px; }
  table.evt-table thead th {
    position: sticky; top: 0; text-align: left; padding: 9px 12px; font-size: 10px;
    text-transform: uppercase; letter-spacing: .5px; color: var(--text-faint); font-family: var(--mono);
    background: var(--bg-elevated); border-bottom: 1px solid var(--border-strong); font-weight: 700;
  }
  table.evt-table tbody tr { border-bottom: 1px solid var(--border); }
  table.evt-table tbody tr:nth-child(even) { background: rgba(255,255,255,0.012); }
  table.evt-table tbody tr:hover { background: var(--surface-2); }
  table.evt-table td { padding: 8px 12px; vertical-align: middle; color: var(--text); }
  table.evt-table td.t-time { font-family: var(--mono); color: var(--text-dim); white-space: nowrap; font-size: 11.5px; }
  table.evt-table td.t-sev { white-space: nowrap; font-weight: 700; font-size: 11px; text-transform: uppercase; letter-spacing: .3px; }
  .sev-dot { width: 7px; height: 7px; border-radius: 2px; display: inline-block; margin-right: 7px; vertical-align: middle; }
  .sev-dot.critical { background: var(--critical); }
  .sev-dot.high { background: var(--high); }
  .sev-dot.medium { background: var(--medium); }
  .sev-dot.low { background: var(--low); }
  td.t-sev.critical { color: var(--critical); }
  td.t-sev.high { color: var(--high); }
  td.t-sev.medium { color: var(--medium); }
  td.t-sev.low { color: var(--low); }
  table.evt-table td.t-attack { display: flex; align-items: center; gap: 8px; min-width: 220px; }
  table.evt-table td.t-user, table.evt-table td.t-agent { font-family: var(--mono); color: var(--text-dim); font-size: 11.8px; }
  table.evt-table td.t-rule { font-family: var(--mono); color: var(--text-faint); font-size: 11.5px; }
  table.evt-table td.t-score { font-family: var(--mono); font-size: 11.5px; text-align: right; }
  .src-pill {
    font-size: 9.5px; font-family: var(--mono); padding: 2px 7px; border-radius: 3px; font-weight: 700;
    letter-spacing: .3px;
  }
  .src-pill.ml { color: var(--accent-2); background: rgba(138,99,210,0.12); border: 1px solid rgba(138,99,210,0.35); }
  .src-pill.rule { color: var(--accent); background: rgba(0,184,169,0.10); border: 1px solid rgba(0,184,169,0.3); }
  .ar-pill {
    font-size: 9px; color: var(--good); border: 1px solid var(--good); border-radius: 3px;
    padding: 1px 6px; font-family: var(--mono); margin-left: 6px;
  }
  .icon-badge {
    display: inline-flex; align-items: center; justify-content: center;
    width: 24px; height: 18px; border-radius: 4px; flex-shrink: 0;
    font-family: var(--mono); font-size: 9.5px; font-weight: 700; letter-spacing: 0.2px;
    border: 1px solid transparent;
  }
  tr.row-new { animation: row-flash 1.6s ease-out; }
  @keyframes row-flash { 0% { background: rgba(0,184,169,0.14); } 100% { background: transparent; } }

  .empty-state { text-align: center; padding: 42px 20px; color: var(--text-faint); font-size: 13px; }

  /* ---------------- Coverage panel ---------------- */
  .coverage-panel { border-color: var(--border); }
  .coverage-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
  @media (max-width: 760px) { .coverage-grid { grid-template-columns: 1fr; } }
  .coverage-col-label {
    font-family: var(--mono); font-size: 11px; font-weight: 700; letter-spacing: .4px;
    text-transform: uppercase; margin-bottom: 10px;
  }
  .coverage-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
  .coverage-chips .chip {
    font-family: var(--mono); font-size: 10.5px; font-weight: 700; padding: 3px 9px;
    border-radius: 4px; background: rgba(63,182,127,0.12); color: var(--good);
    border: 1px solid rgba(63,182,127,0.3);
  }
  .coverage-chips .chip.dim {
    background: rgba(224,195,65,0.1); color: var(--medium); border-color: rgba(224,195,65,0.28);
  }
  .coverage-note { font-size: 11px; color: var(--text-dim); line-height: 1.5; }
  .section-label {
    font-family: var(--mono); font-size: 11px; letter-spacing: 1.4px; color: var(--text-faint);
    text-transform: uppercase; margin: 2px 2px 10px;
  }

  /* ---------------- Model cards ---------------- */
  .model-hero { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; margin-bottom: 20px; }
  @media (max-width: 1180px) { .model-hero { grid-template-columns: 1fr; } }
  .model-card { position: relative; border: 1px solid var(--border); border-radius: 6px; padding: 16px 18px 14px; background: var(--surface); }
  .model-card.mc-live { border-left: 3px solid var(--mc-color, var(--accent)); }
  .model-card .mc-head { display: flex; justify-content: space-between; align-items: center; }
  .model-card .mc-id { display: flex; align-items: center; gap: 10px; }
  .model-card .mc-name { font-weight: 700; font-size: 15.5px; font-family: var(--mono); color: var(--mc-color, var(--text)); }
  .model-card .mc-legend { display: flex; align-items: center; gap: 6px; font-size: 10.5px; color: var(--text-dim); font-family: var(--mono); }
  .model-card .mc-legend i { display: inline-block; width: 14px; height: 0; border-top: 2px dashed var(--mc-color, var(--text-faint)); }
  .model-card .mc-status { font-family: var(--mono); font-size: 9px; letter-spacing: .5px; font-weight: 700; padding: 2px 7px; border-radius: 3px; }
  .model-card .mc-status.idle { background: var(--surface-2); color: var(--text-faint); border: 1px solid var(--border-strong); }
  .model-card .mc-status.live { background: var(--surface-2); color: var(--mc-color, var(--good)); border: 1px solid var(--mc-color, var(--good)); }
  .model-card .mc-meta { font-size: 10.5px; color: var(--text-dim); font-family: var(--mono); margin: 2px 0 10px; }
  .model-chart-row { display: flex; gap: 8px; }
  .model-yaxis { display: flex; flex-direction: column; justify-content: space-between; font-size: 9.5px; color: var(--text-faint); font-family: var(--mono); width: 18px; text-align: right; padding: 2px 0; }
  .model-canvas { flex: 1; width: 100%; height: 190px; display: block; border-radius: 6px; }
  .model-card .mc-footer { display: flex; justify-content: space-between; align-items: baseline; margin-top: 10px; font-size: 11px; color: var(--text-dim); font-family: var(--mono); }
  .model-card .mc-footer .mc-score-readout { color: var(--text); font-size: 13px; font-weight: 700; }
  .model-card .mc-count b { color: var(--text); }

  /* ---------------- Donuts / bars ---------------- */
  .donut-row { display: flex; gap: 18px; align-items: center; }
  .donut-legend { flex: 1; display: flex; flex-direction: column; gap: 6px; }
  .legend-item { display: flex; align-items: center; gap: 7px; font-size: 12px; }
  .legend-swatch { width: 9px; height: 9px; border-radius: 2px; flex-shrink: 0; }
  .legend-item .n { margin-left: auto; color: var(--text-dim); font-family: var(--mono); }
  .bar-row { margin-bottom: 12px; }
  .bar-row .bar-label { display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 5px; }
  .bar-row .bar-label span:last-child { color: var(--text-dim); font-family: var(--mono); }
  .bar-track { height: 6px; border-radius: 3px; background: var(--surface-2); overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 3px; background: var(--accent); transition: width 0.5s ease; }

  /* ---------------- Inspection ---------------- */
  .insp-tabs { display: flex; gap: 6px; margin-bottom: 16px; }
  .insp-tab {
    font-family: var(--mono); font-size: 11.5px; font-weight: 700; letter-spacing: .3px;
    padding: 7px 16px; border-radius: 4px; border: 1px solid var(--border-strong);
    background: transparent; color: var(--text-dim); cursor: pointer; transition: all .15s ease;
  }
  .insp-tab:hover { color: var(--text); border-color: var(--text-faint); }
  .insp-tab.active { background: var(--surface-2); border-color: var(--insp-color, var(--accent)); color: var(--insp-color, var(--text)); }
  .insp-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
  @media (max-width: 980px) { .insp-grid { grid-template-columns: repeat(2, 1fr); } }
  @media (max-width: 520px) { .insp-grid { grid-template-columns: 1fr; } }
  .insp-tile { border: 1px solid var(--border); border-radius: 6px; padding: 13px 15px; background: var(--surface-2); }
  .insp-tile .label { font-size: 10px; color: var(--text-faint); text-transform: uppercase; letter-spacing: .8px; font-family: var(--mono); margin-bottom: 8px; }
  .insp-tile .big { font-size: 21px; font-weight: 800; font-family: var(--mono); }
  .insp-bar-track { height: 7px; border-radius: 99px; background: var(--bg-elevated); margin-top: 10px; overflow: hidden; }
  .insp-bar-fill { height: 100%; border-radius: 99px; transition: width .3s ease; }
  .range-bar-wrap { grid-column: span 2; }
  .range-bar { position: relative; height: 6px; border-radius: 3px; background: var(--bg-elevated); margin-top: 22px; }
  .range-bar .range-fill { position: absolute; top: 0; bottom: 0; border-radius: 3px; }
  .range-bar .range-thr { position: absolute; top: -4px; bottom: -4px; width: 2px; background: var(--critical); }
  .range-bar .range-last { position: absolute; top: -3px; width: 8px; height: 8px; border-radius: 50%; transform: translateX(-50%); }
  .range-bar .range-tick-label { position: absolute; top: -20px; font-size: 9px; font-family: var(--mono); color: var(--text-faint); transform: translateX(-50%); white-space: nowrap; }
  .live-caveat { font-size: 11px; color: var(--text-dim); margin-top: 14px; line-height: 1.5; }

  /* ---------------- Raw log ---------------- */
  #rawLog { max-height: 420px; overflow-y: auto; font-family: var(--mono); font-size: 11.5px; background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 4px; }
  .raw-entry { border-bottom: 1px solid var(--border); padding: 8px 10px; }
  .raw-entry:last-child { border-bottom: none; }
  .raw-entry summary { cursor: pointer; color: var(--text-dim); display: flex; gap: 10px; align-items: center; list-style: none; }
  .raw-entry summary::-webkit-details-marker { display: none; }
  .raw-entry summary .rt { color: var(--accent); }
  .raw-entry pre { margin: 8px 0 0; white-space: pre-wrap; word-break: break-all; color: #b4c0cf; font-size: 11px; line-height: 1.5; }
</style>
</head>
<body>
<div class="shell">
  <aside class="sidebar">
    <div class="sidebar-brand">
      <div class="mark">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#00b8a9" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="12" cy="5" r="2.4"></circle>
          <circle cx="5" cy="19" r="2.4"></circle>
          <circle cx="19" cy="19" r="2.4"></circle>
          <path d="M12 7.4V12M12 12L6.6 17M12 12L17.4 17"></path>
        </svg>
      </div>
      <div>
        <h1>AD-SOC</h1>
        <div class="sub">UFCE8A-30-3</div>
      </div>
    </div>
    <nav class="sidebar-nav">
      <div class="nav-section-label">Monitoring</div>
      <button class="nav-item active" data-tab="tabFeed" onclick="showTab('tabFeed', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="6" x2="20" y2="6"></line><line x1="4" y1="12" x2="20" y2="12"></line><line x1="4" y1="18" x2="14" y2="18"></line></svg>
        Alert Queue <span class="nav-badge" id="tabCountFeed">0</span>
      </button>
      <button class="nav-item" data-tab="tabModels" onclick="showTab('tabModels', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"></rect><rect x="14" y="3" width="7" height="7" rx="1.5"></rect><rect x="3" y="14" width="7" height="7" rx="1.5"></rect><rect x="14" y="14" width="7" height="7" rx="1.5"></rect></svg>
        Model Monitor
      </button>
      <button class="nav-item" data-tab="tabAnalytics" onclick="showTab('tabAnalytics', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"></path><path d="M7 16l4-6 4 3 5-8"></path></svg>
        Analytics
      </button>
      <button class="nav-item" data-tab="tabInspect" onclick="showTab('tabInspect', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="5" r="2.2"></circle><circle cx="5" cy="19" r="2.2"></circle><circle cx="19" cy="19" r="2.2"></circle><path d="M12 7.2V13M12 13L6.4 17.2M12 13L17.6 17.2"></path></svg>
        Inspection
      </button>
      <button class="nav-item" data-tab="tabRaw" onclick="showTab('tabRaw', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16v16H4z"></path><path d="M8 9h8M8 13h8M8 17h4"></path></svg>
        Raw Log
      </button>
    </nav>
    <div class="sidebar-footer">
      <div class="sf-row"><span class="k">Status</span><span class="v" id="status">connecting</span></div>
      <div class="sf-row"><span class="k">Monitoring</span><span class="v" id="statUptime">just now</span></div>
      <div class="sf-row"><span class="k">Clock</span><span class="v" id="clock">--:--:--</span></div>
    </div>
  </aside>

  <div class="main-col">
    <header class="topbar">
      <div class="topbar-title" id="pageTitle">Alert Queue<span class="crumb">live detections &middot; Wazuh + ML fusion</span></div>
      <div class="topbar-right">
        <input class="search-box" id="searchBox" placeholder="Filter by user, rule ID or attack..." oninput="applyFilter()">
        <span class="org-chip">projectlab.aj.local</span>
      </div>
    </header>

    <div class="content">
      <div class="kpi-strip">
        <div class="kpi-card total"><div class="label">Total Alerts</div><div class="value" id="statTotal">0</div></div>
        <div class="kpi-card critical"><div class="label">Critical</div><div class="value" id="statCritical">0</div></div>
        <div class="kpi-card high"><div class="label">High</div><div class="value" id="statHigh">0</div></div>
        <div class="kpi-card mlc"><div class="label">ML Detections</div><div class="value" id="statMl">0</div></div>
        <div class="kpi-card ar"><div class="label">Auto-Contained</div><div class="value" id="statAr">0</div></div>
        <div class="kpi-card"><div class="label">Monitoring Since</div><div class="value" id="statUptime2" style="font-size:14px;">just now</div></div>
      </div>

      <!-- TAB: Alert Queue -->
      <div class="tab-panel active" id="tabFeed">
        <div class="panel" id="liveDetectionsPanel">
          <h2>Alert Queue <span class="hint">Wazuh rules + ML fusion</span></h2>
          <div id="banner"></div>
          <div id="tableWrap" class="table-wrap">
            <table class="evt-table">
              <thead>
                <tr>
                  <th>Time</th><th>Severity</th><th>Attack</th><th>Rule</th>
                  <th>Target User</th><th>Agent</th><th>Source</th><th>Score</th>
                </tr>
              </thead>
              <tbody id="rows"></tbody>
            </table>
          </div>
          <div id="emptyState" class="empty-state">No detections yet &mdash; this updates the instant an attack fires.</div>
        </div>
      </div>

      <!-- TAB: Model Monitor -->
      <div class="tab-panel" id="tabModels">
        <div class="panel-stack">
          <div class="panel coverage-panel">
            <h2>Detection Coverage <span class="hint">what's actually validated vs. rule-only</span></h2>
            <div class="coverage-grid">
              <div class="coverage-col">
                <div class="coverage-col-label" style="color:var(--good);">ML-validated (LSTM + BiLSTM + LogBERT)</div>
                <div class="coverage-chips">
                  <span class="chip">Kerberoasting</span>
                  <span class="chip">AS-REP Roasting</span>
                  <span class="chip">Password Spraying</span>
                  <span class="chip">DCSync</span>
                </div>
                <div class="coverage-note">Trained and evaluated on labeled windows for these 4 attacks only &mdash; thresholds and metrics in the Inspection tab refer to this scope.</div>
              </div>
              <div class="coverage-col">
                <div class="coverage-col-label" style="color:var(--medium);">Wazuh rule-based only (no ML validation)</div>
                <div class="coverage-chips">
                  <span class="chip dim">noPac</span>
                  <span class="chip dim">PetitPotam</span>
                </div>
                <div class="coverage-note">Detected by custom Wazuh rules independent of the ML pipeline. The models may still score these windows (the featurizer is generic), but that has not been measured against ground truth &mdash; treat any such detection as unvalidated.</div>
              </div>
            </div>
          </div>

          <div id="modelHeroSection">
            <div class="section-label">ACTIVE DIRECTORY ML LIVE THREAT DETECTION &middot; ANOMALY SCORE VS. THRESHOLD</div>
            <div class="model-hero" id="modelCards"></div>
          </div>
        </div>
      </div>

      <!-- TAB: Analytics -->
      <div class="tab-panel" id="tabAnalytics">
        <div class="mini-grid">
          <div class="panel">
            <h2>Severity Mix</h2>
            <div class="donut-row">
              <canvas id="donutSeverity" width="110" height="110"></canvas>
              <div class="donut-legend" id="legendSeverity"></div>
            </div>
          </div>
          <div class="panel">
            <h2>Detection Source</h2>
            <div class="donut-row">
              <canvas id="donutSource" width="110" height="110"></canvas>
              <div class="donut-legend" id="legendSource"></div>
            </div>
          </div>
          <div class="panel">
            <h2>By Attack Type</h2>
            <div id="byAttack"></div>
          </div>
          <div class="panel">
            <h2>Alert Activity</h2>
            <canvas id="timeline" width="400" height="64"></canvas>
          </div>
        </div>
      </div>

      <!-- TAB: Inspection -->
      <div class="tab-panel" id="tabInspect">
        <div class="panel" id="inspectionPanelSection">
          <h2>Inspection Panel <span class="hint">per-model live session detail</span></h2>
          <div class="insp-tabs" id="inspTabs"></div>
          <div id="inspBody"></div>
          <div class="live-caveat">
            Figures above are drawn from alerts fired in this running session only &mdash; a live operational
            read of each model, not a held-out-test-set evaluation.
          </div>
        </div>
      </div>

      <!-- TAB: Raw Log -->
      <div class="tab-panel" id="tabRaw">
        <div class="panel">
          <h2>Raw Alert Log <span class="hint">exact JSON Wazuh/adserve wrote &mdash; newest first, click to expand</span></h2>
          <div id="rawLog"></div>
        </div>
      </div>
    </div>
  </div>
</div>
<audio id="beep" preload="auto">
  <source src="data:audio/wav;base64,UklGRl9vT19XQVZFZm10IBAAAAABAAEAQB8AAEAfAAABAAgAZGF0YQAAAAA=" type="audio/wav">
</audio>
<script>
const seenKeys = new Set();
const COLORS = {
  critical: "#e5484d", high: "#f0883e", medium: "#e0c341", low: "#4e9fe0",
  rule: "#00b8a9", ml: "#8a63d2",
};
const MODEL_COLORS = { lstm: "#4e9fe0", bilstm: "#3fb67f", logbert: "#c084fc" };
const MODEL_NAMES = { lstm: "LSTM", bilstm: "BiLSTM", logbert: "LogBERT" };
let MODEL_THRESHOLDS = { lstm: 11.0, bilstm: 9.7, logbert: 12.1 };
const PAGE_TITLES = {
  tabFeed: ["Alert Queue", "live detections &middot; Wazuh + ML fusion"],
  tabModels: ["Model Monitor", "LSTM / BiLSTM / LogBERT live anomaly scoring"],
  tabAnalytics: ["Analytics", "severity, source and attack-type breakdown"],
  tabInspect: ["Inspection", "per-model session detail"],
  tabRaw: ["Raw Log", "exact alert JSON, newest first"],
};
let filterText = "";

function sevDot(sev) { return `<span class="sev-dot ${sev}"></span>`; }

let lastPollData = null;

function showTab(tabId, btnEl) {
  document.querySelectorAll(".nav-item").forEach(el => el.classList.remove("active"));
  document.querySelectorAll(".tab-panel").forEach(el => el.classList.remove("active"));
  btnEl.classList.add("active");
  document.getElementById(tabId).classList.add("active");
  const titles = PAGE_TITLES[tabId];
  if (titles) {
    document.getElementById("pageTitle").innerHTML = `${titles[0]}<span class="crumb">${titles[1]}</span>`;
  }
  if (lastPollData) {
    const events = lastPollData.events;
    if (tabId === "tabModels") renderModelCards(events);
    if (tabId === "tabAnalytics") drawTimeline(events);
    if (tabId === "tabInspect") renderInspectionPanel(events);
  }
}

function applyFilter() {
  filterText = document.getElementById("searchBox").value.trim().toLowerCase();
  if (lastPollData) renderAlertTable(lastPollData.events);
}

function tick() { document.getElementById("clock").textContent = new Date().toLocaleTimeString(); }
setInterval(tick, 1000);
tick();

function drawDonut(canvasId, segments) {
  const canvas = document.getElementById(canvasId);
  const ctx = canvas.getContext("2d");
  const w = canvas.width, h = canvas.height, cx = w / 2, cy = h / 2;
  const rOuter = Math.min(w, h) / 2 - 2, rInner = rOuter * 0.58;
  ctx.clearRect(0, 0, w, h);

  const total = segments.reduce((s, x) => s + x.value, 0);
  if (total === 0) {
    ctx.strokeStyle = "rgba(255,255,255,0.07)";
    ctx.lineWidth = rOuter - rInner;
    ctx.beginPath();
    ctx.arc(cx, cy, (rOuter + rInner) / 2, 0, Math.PI * 2);
    ctx.stroke();
    return;
  }

  let start = -Math.PI / 2;
  for (const seg of segments) {
    if (seg.value <= 0) continue;
    const frac = seg.value / total;
    const end = start + frac * Math.PI * 2;
    ctx.beginPath();
    ctx.arc(cx, cy, (rOuter + rInner) / 2, start, end);
    ctx.lineWidth = rOuter - rInner;
    ctx.strokeStyle = seg.color;
    ctx.lineCap = "butt";
    ctx.stroke();
    start = end;
  }

  ctx.fillStyle = "#e4e9ef";
  ctx.font = "700 16px -apple-system, Segoe UI, sans-serif";
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(total, cx, cy);
}

function renderLegend(elId, segments) {
  const el = document.getElementById(elId);
  el.innerHTML = "";
  for (const seg of segments) {
    const row = document.createElement("div");
    row.className = "legend-item";
    row.innerHTML = `<span class="legend-swatch" style="background:${seg.color}"></span><span>${seg.label}</span><span class="n">${seg.value}</span>`;
    el.appendChild(row);
  }
}

function niceCeiling(v) {
  const step = v > 20 ? 5 : 2;
  return Math.max(step, Math.ceil((v * 1.15) / step) * step);
}

function drawModelChart(canvas, points, threshold, color) {
  const ctx = canvas.getContext("2d");
  const w = canvas.width = canvas.clientWidth;
  const h = canvas.height = canvas.clientHeight || 190;
  ctx.clearRect(0, 0, w, h);

  const scores = points.map(p => p.score);
  const maxVal = niceCeiling(Math.max(threshold || 0, ...scores, 1));
  const minVal = 0;
  const padT = 10, padB = 18;
  const toY = v => h - padB - ((v - minVal) / (maxVal - minVal)) * (h - padT - padB);

  const tickCount = 5;
  ctx.strokeStyle = "rgba(255,255,255,0.055)";
  ctx.lineWidth = 1;
  for (let i = 0; i <= tickCount; i++) {
    const v = (maxVal / tickCount) * i;
    const y = toY(v);
    ctx.beginPath();
    ctx.moveTo(0, y); ctx.lineTo(w, y);
    ctx.stroke();
  }

  if (threshold) {
    const ty = toY(threshold);
    ctx.save();
    ctx.setLineDash([5, 4]);
    ctx.strokeStyle = "rgba(229,72,77,0.8)";
    ctx.lineWidth = 1.2;
    ctx.beginPath();
    ctx.moveTo(0, ty); ctx.lineTo(w, ty);
    ctx.stroke();
    ctx.restore();
    ctx.setLineDash([]);
  }

  if (points.length === 0) return { maxVal, tickCount };

  if (points.length === 1) {
    const p = points[0];
    const x = w / 2;
    const y = toY(p.score);
    ctx.beginPath();
    ctx.arc(x, y, 4, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.fill();
    ctx.fillStyle = color;
    ctx.font = "11px monospace";
    ctx.textAlign = "center";
    ctx.fillText(p.score.toFixed(2), x, Math.max(12, y - 10));
    ctx.textAlign = "left";
    return { maxVal, tickCount };
  }

  const stepX = w / (points.length - 1);

  ctx.beginPath();
  points.forEach((p, i) => {
    const x = i * stepX, y = toY(p.score);
    if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  });
  ctx.lineTo((points.length - 1) * stepX, h - padB);
  ctx.lineTo(0, h - padB);
  ctx.closePath();
  ctx.fillStyle = color + "22";
  ctx.fill();

  ctx.beginPath();
  points.forEach((p, i) => {
    const x = i * stepX, y = toY(p.score);
    if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  });
  ctx.strokeStyle = color;
  ctx.lineWidth = 1.6;
  ctx.stroke();

  const lastX = (points.length - 1) * stepX, lastY = toY(points[points.length - 1].score);
  ctx.beginPath();
  ctx.arc(lastX, lastY, 3, 0, Math.PI * 2);
  ctx.fillStyle = color;
  ctx.fill();

  return { maxVal, tickCount };
}

const MODEL_ICONS = { lstm: "LS", bilstm: "BL", logbert: "LB" };

function renderModelCards(events) {
  const wrap = document.getElementById("modelCards");
  const models = Object.keys(MODEL_THRESHOLDS);
  if (!wrap.dataset.built) {
    wrap.innerHTML = models.map(m => `
      <div class="model-card" id="card-${m}" style="--mc-color:${MODEL_COLORS[m]}">
        <div class="mc-head">
          <div class="mc-id">
            <span class="icon-badge" style="background:${MODEL_COLORS[m]}22;color:${MODEL_COLORS[m]};border-color:${MODEL_COLORS[m]}55;">${MODEL_ICONS[m]}</span>
            <span class="mc-name">${MODEL_NAMES[m]}</span>
          </div>
          <div class="mc-legend"><i></i>threshold <span class="mc-status idle" id="status-${m}" style="margin-left:6px;">IDLE</span></div>
        </div>
        <div class="mc-meta" id="meta-${m}">threshold ${MODEL_THRESHOLDS[m].toFixed(2)}</div>
        <div class="model-chart-row">
          <div class="model-yaxis" id="yaxis-${m}"></div>
          <canvas class="model-canvas" id="spark-${m}"></canvas>
        </div>
        <div class="mc-footer">
          <span class="mc-count" id="count-${m}">0 detections</span>
          <span class="mc-score-readout" id="score-${m}">&mdash;</span>
        </div>
      </div>`).join("");
    wrap.dataset.built = "1";
  }

  for (const m of models) {
    const matches = events.filter(e => e.ml_model === m && e.ml_score !== null && e.ml_score !== undefined);
    const pts = matches
      .slice(0, 40)
      .reverse()
      .map(e => ({ score: e.ml_score, alert: true, ml_threshold: e.ml_threshold }));

    const liveThreshold = matches.length && matches[0].ml_threshold != null
      ? matches[0].ml_threshold
      : MODEL_THRESHOLDS[m];
    const thresholdIsLive = matches.length && matches[0].ml_threshold != null;

    const canvas = document.getElementById(`spark-${m}`);
    let axisInfo = { maxVal: niceCeiling(liveThreshold), tickCount: 5 };
    if (canvas) axisInfo = drawModelChart(canvas, pts, liveThreshold, MODEL_COLORS[m]) || axisInfo;

    const yaxisEl = document.getElementById(`yaxis-${m}`);
    if (yaxisEl) {
      const { maxVal, tickCount } = axisInfo;
      const labels = [];
      for (let i = tickCount; i >= 0; i--) labels.push(Math.round((maxVal / tickCount) * i));
      yaxisEl.innerHTML = labels.map(v => `<span>${v}</span>`).join("");
    }

    const metaEl = document.getElementById(`meta-${m}`);
    if (metaEl) {
      metaEl.textContent = `threshold ${liveThreshold.toFixed(2)}${thresholdIsLive ? "" : " (default, unconfirmed)"}`;
    }

    const n = pts.length;
    const lastScore = n ? pts[n - 1].score : null;

    const cardEl = document.getElementById(`card-${m}`);
    const statusEl = document.getElementById(`status-${m}`);
    if (statusEl && cardEl) {
      if (n > 0) {
        statusEl.textContent = "LIVE";
        statusEl.className = "mc-status live";
        cardEl.classList.add("mc-live");
      } else {
        statusEl.textContent = "ARMED";
        statusEl.className = "mc-status idle";
        cardEl.classList.remove("mc-live");
      }
    }

    const scoreEl = document.getElementById(`score-${m}`);
    if (scoreEl) {
      const margin = lastScore != null ? lastScore - liveThreshold : null;
      let color = "var(--text)";
      if (margin != null) color = margin >= 0 ? "var(--critical)" : (margin > -0.5 ? "var(--high)" : "var(--good)");
      scoreEl.innerHTML = lastScore != null
        ? `<span style="color:${color}">${lastScore.toFixed(2)}</span>`
        : "&mdash;";
    }

    const countEl = document.getElementById(`count-${m}`);
    if (countEl) {
      let note = "";
      if (n === 0 && m === "logbert") {
        note = ` <span style="color:var(--text-faint);">&mdash; none live yet</span>`;
      }
      countEl.innerHTML = `<b>${n}</b> detections${note}`;
    }
  }
}

let inspModel = "lstm";
let lastEventsForInsp = [];

function renderInspectionPanel(events) {
  lastEventsForInsp = events;
  const models = Object.keys(MODEL_NAMES);

  const tabsEl = document.getElementById("inspTabs");
  if (!tabsEl.dataset.built) {
    tabsEl.innerHTML = models.map(m =>
      `<button class="insp-tab" id="tab-${m}" style="--insp-color:${MODEL_COLORS[m]}" onclick="selectInspModel('${m}')">${MODEL_NAMES[m]}</button>`
    ).join("");
    tabsEl.dataset.built = "1";
  }
  models.forEach(m => {
    const tabEl = document.getElementById(`tab-${m}`);
    if (tabEl) tabEl.classList.toggle("active", m === inspModel);
  });

  const m = inspModel;
  const matches = events.filter(e => e.ml_model === m && e.ml_score != null);
  const n = matches.length;
  const scores = matches.map(e => e.ml_score);
  const last = n ? scores[0] : null;
  const min = n ? Math.min(...scores) : null;
  const max = n ? Math.max(...scores) : null;
  const thr = (matches[0] && matches[0].ml_threshold != null) ? matches[0].ml_threshold : MODEL_THRESHOLDS[m];
  const margin = last != null ? last - thr : null;
  const color = MODEL_COLORS[m];

  const scale = niceCeiling(Math.max(thr, max || 0, 1));
  const pct = v => v == null ? 0 : Math.min(100, Math.max(0, (v / scale) * 100));

  const marginColor = margin == null ? "var(--text-faint)" : (margin >= 0 ? "var(--critical)" : "var(--good)");
  const marginBig = margin == null ? "&mdash;" : `${margin >= 0 ? "+" : ""}${margin.toFixed(2)}`;
  const marginCaption = margin == null ? "" : (margin >= 0 ? "over threshold" : "under threshold");

  document.getElementById("inspBody").innerHTML = `
    <div class="insp-grid">
      <div class="insp-tile">
        <div class="label">Detections this session</div>
        <div class="big" style="color:${color}">${n}</div>
      </div>
      <div class="insp-tile">
        <div class="label">Last score</div>
        <div class="big">${last != null ? last.toFixed(2) : "&mdash;"}</div>
        <div class="insp-bar-track"><div class="insp-bar-fill" style="width:${pct(last)}%;background:${color};"></div></div>
      </div>
      <div class="insp-tile">
        <div class="label">Margin vs. threshold</div>
        <div class="big" style="color:${marginColor};">${marginBig}</div>
        <div style="font-size:10.5px;color:var(--text-faint);font-family:var(--mono);margin-top:2px;">${marginCaption}</div>
        <div class="insp-bar-track"><div class="insp-bar-fill" style="width:${pct(thr)}%;background:var(--critical);opacity:.55;"></div></div>
      </div>
      <div class="insp-tile">
        <div class="label">Threshold (live)</div>
        <div class="big">${thr.toFixed(2)}</div>
      </div>
      <div class="insp-tile range-bar-wrap">
        <div class="label">Live score range this session</div>
        <div class="range-bar">
          ${n ? `<div class="range-fill" style="left:${pct(min)}%;width:${Math.max(1, pct(max) - pct(min))}%;background:${color}66;"></div>` : ""}
          <div class="range-thr" style="left:${pct(thr)}%;"></div>
          <div class="range-tick-label" style="left:${pct(thr)}%;color:var(--critical);">thr ${thr.toFixed(2)}</div>
          ${n ? `<div class="range-last" style="left:${pct(last)}%;background:${color};color:${color};"></div>` : ""}
        </div>
        <div style="display:flex;justify-content:space-between;font-size:10px;color:var(--text-faint);font-family:var(--mono);margin-top:6px;">
          <span>min ${min != null ? min.toFixed(2) : "&mdash;"}</span>
          <span>max ${max != null ? max.toFixed(2) : "&mdash;"}</span>
        </div>
      </div>
    </div>`;
}

function selectInspModel(m) {
  inspModel = m;
  renderInspectionPanel(lastEventsForInsp);
}

function renderAlertTable(allEvents) {
  const events = filterText
    ? allEvents.filter(ev => {
        const hay = `${ev.attack} ${ev.target_user} ${ev.rule_id} ${ev.agent_name || ""} ${ev.ml_model || ""}`.toLowerCase();
        return hay.includes(filterText);
      })
    : allEvents;

  const rows = document.getElementById("rows");
  rows.innerHTML = "";
  document.getElementById("emptyState").style.display = events.length ? "none" : "block";
  document.getElementById("tableWrap").style.display = events.length ? "block" : "none";

  for (const ev of events) {
    const key = ev.received_at + ev.rule_id + ev.target_user;
    const tr = document.createElement("tr");
    if (!seenKeys.has(key)) {
      seenKeys.add(key);
      tr.className = "row-new";
    }
    const arTag = ev.ar_eligible ? '<span class="ar-pill">AR</span>' : "";
    const srcTag = `<span class="src-pill ${ev.source}">${ev.source === "ml" ? "ML" : "RULE"}</span>`;
    const iconColor = ev.icon_color || "#6b7684";
    const iconBadge = `<span class="icon-badge" style="background:${iconColor}22;color:${iconColor};border:1px solid ${iconColor}55">${ev.icon || "??"}</span>`;
    const scoreTxt = ev.ml_score != null ? ev.ml_score.toFixed(2) : "&mdash;";
    tr.innerHTML = `
      <td class="t-time">${new Date(ev.received_at).toLocaleTimeString()}</td>
      <td class="t-sev ${ev.severity}">${sevDot(ev.severity)}${ev.severity}</td>
      <td class="t-attack">${iconBadge}<span>${ev.attack}</span>${arTag}</td>
      <td class="t-rule">${ev.rule_id}</td>
      <td class="t-user">${ev.target_user}</td>
      <td class="t-agent">${ev.agent_name || "-"}</td>
      <td>${srcTag}</td>
      <td class="t-score">${scoreTxt}</td>`;
    rows.appendChild(tr);
  }
}

async function poll() {
  try {
    const res = await fetch("/api/alerts");
    const data = await res.json();
    if (data.model_thresholds) MODEL_THRESHOLDS = data.model_thresholds;
    lastPollData = data;

    document.getElementById("status").textContent = "LIVE";
    document.getElementById("status").className = "live";

    document.getElementById("statTotal").textContent = data.stats.total;
    document.getElementById("tabCountFeed").textContent = data.stats.total;
    document.getElementById("statCritical").textContent = data.stats.by_severity.critical || 0;
    document.getElementById("statHigh").textContent = data.stats.by_severity.high || 0;
    document.getElementById("statMl").textContent = (data.stats.by_source && data.stats.by_source.ml) || 0;
    document.getElementById("statAr").textContent = data.stats.ar_count || 0;

    const mins = Math.floor(data.uptime_seconds / 60);
    const upText = mins < 1 ? "just now" : (mins + " min ago");
    document.getElementById("statUptime").textContent = upText;
    document.getElementById("statUptime2").textContent = upText;

    const sevSeg = ["critical", "high", "medium", "low"].map(s => ({
      label: s, value: data.stats.by_severity[s] || 0, color: COLORS[s]
    }));
    drawDonut("donutSeverity", sevSeg);
    renderLegend("legendSeverity", sevSeg);

    const srcSeg = [
      { label: "Rule-based (Wazuh)", value: (data.stats.by_source && data.stats.by_source.rule) || 0, color: COLORS.rule },
      { label: "ML (adserve)", value: (data.stats.by_source && data.stats.by_source.ml) || 0, color: COLORS.ml },
    ];
    drawDonut("donutSource", srcSeg);
    renderLegend("legendSource", srcSeg);

    const byAttackDiv = document.getElementById("byAttack");
    byAttackDiv.innerHTML = "";
    const entries = Object.entries(data.stats.by_attack).sort((a, b) => b[1] - a[1]).slice(0, 10);
    const maxCount = entries.length ? entries[0][1] : 1;
    if (entries.length === 0) {
      byAttackDiv.innerHTML = '<div style="color:var(--text-faint);font-size:13px;">Nothing detected yet.</div>';
    }
    for (const [attack, count] of entries) {
      const pct = Math.max(6, Math.round((count / maxCount) * 100));
      const row = document.createElement("div");
      row.className = "bar-row";
      row.innerHTML = `
        <div class="bar-label"><span>${attack}</span><span>${count}</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>`;
      byAttackDiv.appendChild(row);
    }

    const events = data.events;
    renderAlertTable(events);
    if (events.length && !seenKeys.has("__banner_shown__" + events[0].received_at)) {
      // showBanner handles its own seen-dedup internally via seenKeys above
    }
    if (events.length) {
      const top = events[0];
      const key = top.received_at + top.rule_id + top.target_user;
      if (!window._bannerSeen) window._bannerSeen = new Set();
      if (!window._bannerSeen.has(key)) {
        window._bannerSeen.add(key);
        if (window._bannerPrimed) showBanner(top);
      }
      window._bannerPrimed = true;
    }

    drawTimeline(events);
    renderModelCards(events);
    renderRawLog(events);
    renderInspectionPanel(events);
  } catch (e) {
    document.getElementById("status").textContent = "DISCONNECTED";
    document.getElementById("status").className = "";
  }
}

function showBanner(ev) {
  const banner = document.getElementById("banner");
  const iconColor = ev.icon_color || "#6b7684";
  banner.className = "sev-" + ev.severity;
  banner.style.display = "flex";
  banner.innerHTML = `<span class="icon-badge" style="width:30px;height:22px;font-size:11px;background:${iconColor}22;color:${iconColor};border:1px solid ${iconColor}55">${ev.icon || "??"}</span><span>DETECTED: ${ev.attack} (rule ${ev.rule_id}) &mdash; target: ${ev.target_user}</span>`;
  document.getElementById("beep").play().catch(() => {});
  clearTimeout(window._bannerTimeout);
  window._bannerTimeout = setTimeout(() => { banner.style.display = "none"; }, 6000);
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function renderRawLog(events) {
  const wrap = document.getElementById("rawLog");
  if (events.length === 0) {
    wrap.innerHTML = '<div style="color:var(--text-faint);font-size:13px;padding:14px;">No raw alert lines yet.</div>';
    return;
  }
  const openKeys = new Set();
  wrap.querySelectorAll("details[open]").forEach(d => openKeys.add(d.dataset.key));

  wrap.innerHTML = events.slice(0, 50).map(ev => {
    const key = ev.received_at + ev.rule_id + ev.target_user;
    const openAttr = openKeys.has(key) ? "open" : "";
    const iconColor = ev.icon_color || "#6b7684";
    return `
      <details class="raw-entry" data-key="${key}" ${openAttr}>
        <summary>
          <span class="rt">${new Date(ev.received_at).toLocaleTimeString()}</span>
          <span class="icon-badge" style="background:${iconColor}22;color:${iconColor};border:1px solid ${iconColor}55">${ev.icon || "??"}</span>
          <span>${ev.attack}</span>
          <span style="color:var(--text-faint);">rule ${ev.rule_id} &middot; ${ev.target_user}</span>
        </summary>
        <pre>${escapeHtml(ev.raw || "(no raw data captured)")}</pre>
      </details>`;
  }).join("");
}

function drawTimeline(events) {
  const canvas = document.getElementById("timeline");
  const ctx = canvas.getContext("2d");
  const w = canvas.width, h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  const now = Date.now();
  const buckets = 30;
  const bucketMs = 5 * 60 * 1000 / (buckets / 2);
  const counts = new Array(buckets).fill(0);

  for (const ev of events) {
    const t = new Date(ev.received_at).getTime();
    const diff = now - t;
    const idx = buckets - 1 - Math.floor(diff / bucketMs);
    if (idx >= 0 && idx < buckets) counts[idx]++;
  }

  const maxC = Math.max(1, ...counts);
  const barW = w / buckets;
  for (let i = 0; i < buckets; i++) {
    const barH = (counts[i] / maxC) * (h - 6);
    ctx.globalAlpha = counts[i] > 0 ? 0.9 : 0.12;
    ctx.fillStyle = "#00b8a9";
    ctx.fillRect(i * barW + 1, h - barH, barW - 2, barH || 2);
  }
  ctx.globalAlpha = 1;
}

setInterval(poll, 1000);
poll();
</script>
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--alerts-file", default="/var/ossec/logs/alerts/alerts.json")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument(
        "--rule-ids",
        default="",
        help="Comma-separated rule IDs to watch (default: everything in RULE_MAP)",
    )
    args = parser.parse_args()

    rule_ids = DEFAULT_RULE_IDS
    if args.rule_ids:
        rule_ids = {int(r.strip()) for r in args.rule_ids.split(",") if r.strip()}

    t = threading.Thread(target=watcher_loop, args=(args.alerts_file, rule_ids), daemon=True)
    t.start()

    print(f"[server] dashboard at http://{args.host}:{args.port}  (use the host's LAN IP from another machine)")
    app.run(host=args.host, port=args.port, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
