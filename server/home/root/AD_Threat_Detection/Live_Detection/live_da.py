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
# icon is a plain emoji so nothing needs loading from the internet.
# ----------------------------------------------------------------------
RULE_MAP = {
    100510: {"attack": "AS-REP Roasting", "severity": "high", "ar": True, "icon": "AR", "icon_color": "#ff9c3d"},
    100511: {"attack": "Kerberoasting (base)", "severity": "medium", "ar": False, "icon": "KB", "icon_color": "#ffd166"},
    100512: {"attack": "Kerberoasting (burst, 3 in 60s)", "severity": "high", "ar": True, "icon": "KB", "icon_color": "#ff9c3d"},
    100513: {"attack": "Password Spray (different accounts)", "severity": "medium", "ar": False, "icon": "PS", "icon_color": "#ffd166"},
    100514: {"attack": "DCSync", "severity": "critical", "ar": True, "icon": "DS", "icon_color": "#ff3b5c"},
    100515: {"attack": "Password Spray (same source IP)", "severity": "medium", "ar": False, "icon": "PS", "icon_color": "#ffd166"},
    100520: {"attack": "CVE extension (unmapped)", "severity": "medium", "ar": False, "icon": "CV", "icon_color": "#ffd166"},
    100521: {"attack": "CVE extension (unmapped)", "severity": "medium", "ar": False, "icon": "CV", "icon_color": "#ffd166"},
    100522: {"attack": "CVE extension (unmapped)", "severity": "medium", "ar": False, "icon": "CV", "icon_color": "#ffd166"},
    100523: {"attack": "CVE extension (unmapped)", "severity": "medium", "ar": False, "icon": "CV", "icon_color": "#ffd166"},
    100524: {"attack": "noPac (sAMAccountName anomaly)", "severity": "high", "ar": False, "icon": "NP", "icon_color": "#ff9c3d"},
    100525: {"attack": "PetitPotam (pipe-based, unreliable)", "severity": "low", "ar": False, "icon": "PP", "icon_color": "#45c7ef"},
    100526: {"attack": "Remote RPC pipe (5145)", "severity": "medium", "ar": False, "icon": "RP", "icon_color": "#ffd166"},
    100600: {"attack": "ML anomaly", "severity": "high", "ar": False, "icon": "ML", "icon_color": "#b06bff"},
}

# Icon/color used only for rule 100600, overridden per-alert by the real
# ml_model field (see watcher_loop) so LSTM/BiLSTM/LogBERT are visibly
# distinct regardless of whether the browser has an emoji font installed.
MODEL_BADGES = {
    "lstm": {"icon": "LS", "icon_color": "#5b8cff"},
    "bilstm": {"icon": "BL", "icon_color": "#2bdc9a"},
    "logbert": {"icon": "LB", "icon_color": "#b06bff"},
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
        {"attack": f"Unmapped rule {rule_id}", "severity": "medium", "ar": False, "icon": "??", "icon_color": "#7d8ea3"},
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
            badge = MODEL_BADGES.get(ml_model, {"icon": "ML", "icon_color": "#b06bff"})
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
            "icon_color": info.get("icon_color", "#7d8ea3"),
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
<title>AD Threat Detection &mdash; Live SOC View</title>
<style>
  :root {
    --bg-0: #14171c; --panel: #1b1f26; --panel-2: #20252d; --panel-3: #181c22;
    --border: #2c3138; --border-soft: #262b32; --text: #d7dce2; --muted: #8b93a0;
    --critical: #d64f4f; --high: #d4883a; --medium: #c9a53a; --low: #3d84c4;
    --good: #3f9d63; --accent: #3d7cc9; --accent-2: #7a5cad;
    --mono: "Consolas", "SF Mono", "Cascadia Code", monospace;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; height: 100%; }
  body {
    font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
    color: var(--text);
    background: var(--bg-0);
  }

  header {
    padding: 14px 26px; display: flex; justify-content: space-between; align-items: center;
    border-bottom: 1px solid var(--border); background: var(--panel-3);
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .brand .dot {
    width: 8px; height: 8px; border-radius: 50%; background: var(--good);
  }
  .brand h1 { font-size: 16px; margin: 0; font-weight: 600; letter-spacing: 0.1px; }
  .brand .sub { font-size: 11px; color: var(--muted); margin-top: 2px; font-family: var(--mono); }
  #clock { font-size: 12.5px; color: var(--muted); font-family: var(--mono); text-align: right; }
  #status {
    font-size: 10px; color: var(--muted); text-align: right; font-family: var(--mono);
    letter-spacing: .5px; font-weight: 600; text-transform: uppercase;
    display: inline-flex; align-items: center; gap: 6px; margin-top: 3px;
    padding: 2px 9px; border-radius: 3px; background: var(--panel-2); border: 1px solid var(--border-soft);
  }
  #status.live { color: var(--good); }
  #status::before {
    content: ""; width: 6px; height: 6px; border-radius: 50%;
    background: currentColor;
  }
  .brand-icon {
    width: 30px; height: 30px; border-radius: 4px; display: flex; align-items: center; justify-content: center;
    background: var(--panel-2);
    border: 1px solid var(--border); flex-shrink: 0;
  }

  main { padding: 18px 26px 40px; max-width: 1560px; margin: 0 auto; }

  .stat-row { display: grid; grid-template-columns: repeat(6, 1fr); gap: 10px; margin-bottom: 18px; }
  .stat-tile {
    background: var(--panel);
    border: 1px solid var(--border); border-radius: 4px; padding: 13px 15px;
  }
  .stat-tile .label { font-size: 10.5px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.8px; font-family: var(--mono); }
  .stat-tile .value { font-size: 25px; font-weight: 700; margin-top: 5px; font-family: var(--mono); }
  .stat-tile.critical .value { color: var(--critical); }
  .stat-tile.high .value { color: var(--high); }
  .stat-tile.ar .value { color: var(--good); }
  .stat-tile.total .value { color: var(--accent); }
  .stat-tile.mlc .value { color: var(--accent-2); }

  /* Top tab bar - swaps which work area is visible instead of cramming
     everything into one scrolling page. */
  .tab-bar {
    display: flex; gap: 2px; margin-bottom: 18px; padding: 3px;
    background: var(--panel-3); border: 1px solid var(--border); border-radius: 5px;
    overflow-x: auto;
  }
  .tab-btn {
    display: flex; align-items: center; gap: 7px; flex: 1; justify-content: center;
    font-family: "Segoe UI", system-ui, sans-serif; font-size: 12.5px; font-weight: 600; letter-spacing: 0;
    padding: 9px 14px; border-radius: 3px; border: 1px solid transparent;
    background: transparent; color: var(--muted); cursor: pointer; white-space: nowrap;
    transition: background .1s ease, color .1s ease;
  }
  .tab-btn svg { width: 14px; height: 14px; flex-shrink: 0; }
  .tab-btn:hover { color: var(--text); background: rgba(255,255,255,0.04); }
  .tab-btn.active {
    color: #fff; background: var(--accent);
  }
  .tab-btn .tab-count {
    font-size: 10px; padding: 1px 6px; border-radius: 3px; background: rgba(255,255,255,0.1);
  }
  .tab-btn.active .tab-count { background: rgba(0,0,0,0.2); }

  .tab-panel { display: none; }
  .tab-panel.active { display: block; animation: tab-in .2s ease; }
  @keyframes tab-in { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: translateY(0); } }

  .coverage-panel { border-color: var(--border-soft); }
  .coverage-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
  @media (max-width: 760px) { .coverage-grid { grid-template-columns: 1fr; } }
  .coverage-col-label {
    font-family: var(--mono); font-size: 11px; font-weight: 700; letter-spacing: .4px;
    text-transform: uppercase; margin-bottom: 10px;
  }
  .coverage-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
  .coverage-chips .chip {
    font-family: var(--mono); font-size: 10.5px; font-weight: 700; padding: 3px 9px;
    border-radius: 3px; background: rgba(63,157,99,0.12); color: var(--good);
    border: 1px solid rgba(63,157,99,0.3);
  }
  .coverage-chips .chip.dim {
    background: rgba(255,209,102,0.1); color: var(--medium); border-color: rgba(255,209,102,0.28);
  }
  .coverage-note { font-size: 11px; color: var(--muted); line-height: 1.5; }

  .section-label {
    font-family: var(--mono); font-size: 11px; letter-spacing: 1.6px; color: var(--muted);
    text-transform: uppercase; margin: 2px 2px 10px;
  }
  .panel-stack { display: flex; flex-direction: column; gap: 16px; }
  .mini-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 14px; }
  @media (max-width: 760px) { .mini-grid { grid-template-columns: 1fr; } }
  .panel {
    background: var(--panel);
    border: 1px solid var(--border); border-radius: 4px; padding: 16px;
  }
  .panel h2 {
    margin: 0 0 13px; font-size: 11.5px; color: var(--muted); text-transform: uppercase;
    letter-spacing: .6px; font-weight: 600; display: flex; justify-content: space-between; align-items: center;
    padding-bottom: 10px; border-bottom: 1px solid var(--border-soft);
  }
  .panel h2 .hint { font-size: 10px; color: #5d6470; text-transform: none; letter-spacing: 0; font-family: var(--mono); font-weight: 400; }

  #banner {
    display: none; margin-bottom: 14px; padding: 12px 16px; border-radius: 4px;
    font-size: 13.5px; font-weight: 600; font-family: var(--mono);
    align-items: center; gap: 10px;
  }
  .sev-critical { background: rgba(214,79,79,0.12); border: 1px solid var(--critical); color: var(--critical); }
  .sev-high { background: rgba(212,136,58,0.12); border: 1px solid var(--high); color: var(--high); }
  .sev-medium { background: rgba(201,165,58,0.12); border: 1px solid var(--medium); color: var(--medium); }
  .sev-low { background: rgba(61,132,196,0.12); border: 1px solid var(--low); color: var(--low); }

  /* Alert Queue - plain left-accent rows, like a SIEM event list */
  .alert-list { display: flex; flex-direction: column; gap: 1px; max-height: 560px; overflow-y: auto; padding-right: 2px; }
  .alert-card {
    position: relative; border-bottom: 1px solid var(--border-soft); border-left: 3px solid var(--border-soft);
    padding: 10px 12px; background: var(--panel-2);
  }
  .alert-card.sev-critical-acc { border-left-color: var(--critical); }
  .alert-card.sev-high-acc     { border-left-color: var(--high); }
  .alert-card.sev-medium-acc   { border-left-color: var(--medium); }
  .alert-card.sev-low-acc      { border-left-color: var(--low); }
  .alert-card.new-row { animation: flash 1.6s ease-out; }
  @keyframes flash { 0% { background: rgba(61,124,201,0.18); } 100% { background: var(--panel-2); } }
  .ac-top { display: flex; align-items: center; justify-content: space-between; margin-bottom: 6px; }
  .ac-left { display: flex; align-items: center; gap: 9px; min-width: 0; }
  .ac-left .attack-name { font-weight: 600; font-size: 12.5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .ac-time { font-family: var(--mono); font-size: 10.5px; color: var(--muted); flex-shrink: 0; margin-left: 10px; }
  .ac-meta { display: flex; gap: 14px; font-size: 11px; color: var(--muted); font-family: var(--mono); flex-wrap: wrap; }
  .ac-meta b { color: var(--text); font-weight: 600; }
  .badge {
    display: inline-flex; align-items: center; gap: 4px; padding: 2px 8px;
    border-radius: 3px; font-size: 9.5px; font-weight: 700; text-transform: uppercase;
    letter-spacing: 0.4px; font-family: var(--mono); color: #0f1216;
  }
  .badge.critical { background: var(--critical); color: #fff; }
  .badge.high     { background: var(--high); }
  .badge.medium   { background: var(--medium); }
  .badge.low      { background: var(--low); color: #fff; }
  .src-tag { font-size: 9px; font-family: var(--mono); padding: 1px 6px; border-radius: 3px; margin-left: 6px; border: 1px solid var(--border-soft); }
  .src-tag.ml { color: var(--accent-2); }
  .src-tag.rule { color: var(--accent); }
  .ar-tag {
    display: inline-block; margin-left: 6px; font-size: 9px; color: var(--good);
    border: 1px solid var(--good); border-radius: 3px; padding: 1px 6px; font-family: var(--mono);
  }
  .attack-cell { display: flex; align-items: center; gap: 8px; }
  .icon-badge {
    display: inline-flex; align-items: center; justify-content: center;
    width: 26px; height: 20px; border-radius: 5px; flex-shrink: 0;
    font-family: var(--mono); font-size: 10px; font-weight: 700; letter-spacing: 0.3px;
    border: 1px solid transparent;
  }

  #rawLog {
    max-height: 320px; overflow-y: auto; font-family: var(--mono); font-size: 11.5px;
    background: rgba(0,0,0,0.25); border: 1px solid var(--border-soft); border-radius: 8px; padding: 4px;
  }
  .raw-entry { border-bottom: 1px solid var(--border-soft); padding: 8px 10px; }
  .raw-entry:last-child { border-bottom: none; }
  .raw-entry summary {
    cursor: pointer; color: var(--muted); display: flex; gap: 10px; align-items: center;
    list-style: none;
  }
  .raw-entry summary::-webkit-details-marker { display: none; }
  .raw-entry summary .rt { color: var(--accent); }
  .raw-entry pre {
    margin: 8px 0 0; white-space: pre-wrap; word-break: break-all; color: #c3cedd;
    font-size: 11px; line-height: 1.5;
  }

  .live-caveat { font-size: 11px; color: var(--muted); margin-top: 14px; line-height: 1.5; }

  /* Inspection Panel - tabbed per-model detail (image-1 tab technique) */
  .insp-tabs { display: flex; gap: 6px; margin-bottom: 16px; }
  .insp-tab {
    font-family: var(--mono); font-size: 11.5px; font-weight: 700; letter-spacing: .3px;
    padding: 7px 16px; border-radius: 3px; border: 1px solid var(--border-soft);
    background: transparent; color: var(--muted); cursor: pointer; transition: all .15s ease;
  }
  .insp-tab:hover { color: var(--text); border-color: var(--border); }
  .insp-tab.active {
    background: var(--panel-2);
    border-color: var(--insp-color, var(--accent));
    color: var(--insp-color, var(--text));
  }
  /* Inspection Panel now lives in its own full-width tab, so it can use
     more columns on wide screens and still collapse cleanly on narrow ones. */
  .insp-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
  @media (max-width: 980px) { .insp-grid { grid-template-columns: repeat(2, 1fr); } }
  @media (max-width: 520px) { .insp-grid { grid-template-columns: 1fr; } }
  .insp-tile {
    border: 1px solid var(--border-soft); border-radius: 4px; padding: 13px 15px;
    background: var(--panel-2);
  }
  .insp-tile .label {
    font-size: 10px; color: var(--muted); text-transform: uppercase; letter-spacing: .8px;
    font-family: var(--mono); margin-bottom: 8px;
  }
  .insp-tile .big { font-size: 22px; font-weight: 800; font-family: var(--mono); }
  .insp-bar-track {
    height: 7px; border-radius: 99px; background: rgba(255,255,255,0.07); margin-top: 10px; overflow: hidden;
  }
  .insp-bar-fill { height: 100%; border-radius: 99px; transition: width .3s ease; }

  /* glowless min/max range bar, fed with real session min/last/max */
  .range-bar-wrap { grid-column: span 2; }
  @media (max-width: 1180px) { .range-bar-wrap { grid-column: span 2; } }
  .range-bar { position: relative; height: 6px; border-radius: 3px; background: rgba(255,255,255,0.06); margin-top: 22px; }
  .range-bar .range-fill {
    position: absolute; top: 0; bottom: 0; border-radius: 3px;
  }
  .range-bar .range-thr {
    position: absolute; top: -4px; bottom: -4px; width: 2px; background: var(--critical);
  }
  .range-bar .range-last {
    position: absolute; top: -3px; width: 8px; height: 8px; border-radius: 50%;
    transform: translateX(-50%);
  }
  .range-bar .range-tick-label {
    position: absolute; top: -20px; font-size: 9px; font-family: var(--mono); color: var(--muted);
    transform: translateX(-50%); white-space: nowrap;
  }

  .bar-row { margin-bottom: 12px; }
  .bar-row .bar-label { display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 5px; }
  .bar-row .bar-label span:last-child { color: var(--muted); font-family: var(--mono); }
  .bar-track { height: 6px; border-radius: 3px; background: rgba(255,255,255,0.06); overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 3px; background: var(--accent); transition: width 0.5s ease; }

  .empty-state { text-align: center; padding: 42px 20px; color: var(--muted); font-size: 13px; }
  .empty-state .icon { font-size: 36px; margin-bottom: 8px; opacity: 0.55; }

  .donut-row { display: flex; gap: 18px; align-items: center; }
  .donut-legend { flex: 1; display: flex; flex-direction: column; gap: 6px; }
  .legend-item { display: flex; align-items: center; gap: 7px; font-size: 12px; }
  .legend-swatch { width: 9px; height: 9px; border-radius: 2px; flex-shrink: 0; }
  .legend-item .n { margin-left: auto; color: var(--muted); font-family: var(--mono); }

  .model-hero { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; margin-bottom: 20px; }
  @media (max-width: 1180px) { .model-hero { grid-template-columns: 1fr; } }

  .model-card {
    position: relative;
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 16px 18px 14px;
    background: var(--panel);
  }
  .model-card.mc-live {
    border-left: 3px solid var(--mc-color, var(--accent));
  }
  .model-card .mc-head { display: flex; justify-content: space-between; align-items: center; }
  .model-card .mc-id { display: flex; align-items: center; gap: 10px; }
  .model-card .mc-name {
    font-weight: 700; font-size: 16px; font-family: var(--mono);
    letter-spacing: 0; color: var(--mc-color, var(--text));
  }
  .model-card .mc-legend {
    display: flex; align-items: center; gap: 6px; font-size: 10.5px;
    color: var(--muted); font-family: var(--mono);
  }
  .model-card .mc-legend i {
    display: inline-block; width: 14px; height: 0; border-top: 2px dashed var(--mc-color, var(--muted));
  }
  .model-card .mc-status {
    font-family: var(--mono); font-size: 9px; letter-spacing: .5px; font-weight: 700;
    padding: 2px 7px; border-radius: 3px;
  }
  .model-card .mc-status.idle { background: var(--panel-2); color: var(--muted); border: 1px solid var(--border-soft); }
  .model-card .mc-status.live {
    background: var(--panel-2);
    color: var(--mc-color, var(--good)); border: 1px solid var(--mc-color, var(--good));
  }
  .model-card .mc-meta { font-size: 10.5px; color: var(--muted); font-family: var(--mono); margin: 2px 0 10px; }

  .model-chart-row { display: flex; gap: 8px; }
  .model-yaxis {
    display: flex; flex-direction: column; justify-content: space-between;
    font-size: 9.5px; color: var(--muted); font-family: var(--mono);
    width: 18px; text-align: right; padding: 2px 0;
  }
  .model-canvas {
    flex: 1; width: 100%; height: 190px; display: block; border-radius: 8px;
  }

  .model-card .mc-footer {
    display: flex; justify-content: space-between; align-items: baseline;
    margin-top: 10px; font-size: 11px; color: var(--muted); font-family: var(--mono);
  }
  .model-card .mc-footer .mc-score-readout { color: var(--text); font-size: 13px; font-weight: 700; }
  .model-card .mc-count b { color: var(--text); }

  ::-webkit-scrollbar { width: 8px; height: 8px; }
  ::-webkit-scrollbar-thumb { background: var(--border); border-radius: 4px; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="brand-icon">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#9db4ff" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
        <circle cx="12" cy="5" r="2.4"></circle>
        <circle cx="5" cy="19" r="2.4"></circle>
        <circle cx="19" cy="19" r="2.4"></circle>
        <path d="M12 7.4V12M12 12L6.6 17M12 12L17.4 17"></path>
      </svg>
    </div>
    <div>
      <h1>AD Threat Detection Console</h1>
      <div class="sub">UFCE8A-30-3 &middot; Wazuh + LSTM/BiLSTM/LogBERT fusion</div>
    </div>
  </div>
  <div>
    <div id="clock">--:--:--</div>
    <div id="status">connecting...</div>
  </div>
</header>
<main>
  <div class="stat-row">
    <div class="stat-tile total">
      <div class="label">Total Alerts</div>
      <div class="value" id="statTotal">0</div>
    </div>
    <div class="stat-tile critical">
      <div class="label">Critical</div>
      <div class="value" id="statCritical">0</div>
    </div>
    <div class="stat-tile high">
      <div class="label">High</div>
      <div class="value" id="statHigh">0</div>
    </div>
    <div class="stat-tile mlc">
      <div class="label">ML Detections</div>
      <div class="value" id="statMl">0</div>
    </div>
    <div class="stat-tile ar">
      <div class="label">Auto-Contained</div>
      <div class="value" id="statAr">0</div>
    </div>
    <div class="stat-tile">
      <div class="label">Monitoring Since</div>
      <div class="value" id="statUptime" style="font-size:15px;">just now</div>
    </div>
  </div>

  <div class="tab-bar" id="tabBar">
    <button class="tab-btn active" data-tab="tabFeed" onclick="showTab('tabFeed', this)">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="6" x2="20" y2="6"></line><line x1="4" y1="12" x2="20" y2="12"></line><line x1="4" y1="18" x2="14" y2="18"></line></svg>
      Live Feed <span class="tab-count" id="tabCountFeed">0</span>
    </button>
    <button class="tab-btn" data-tab="tabModels" onclick="showTab('tabModels', this)">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"></rect><rect x="14" y="3" width="7" height="7" rx="1.5"></rect><rect x="3" y="14" width="7" height="7" rx="1.5"></rect><rect x="14" y="14" width="7" height="7" rx="1.5"></rect></svg>
      Model Monitor
    </button>
    <button class="tab-btn" data-tab="tabAnalytics" onclick="showTab('tabAnalytics', this)">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"></path><path d="M7 16l4-6 4 3 5-8"></path></svg>
      Analytics
    </button>
    <button class="tab-btn" data-tab="tabInspect" onclick="showTab('tabInspect', this)">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="5" r="2.2"></circle><circle cx="5" cy="19" r="2.2"></circle><circle cx="19" cy="19" r="2.2"></circle><path d="M12 7.2V13M12 13L6.4 17.2M12 13L17.6 17.2"></path></svg>
      Inspection
    </button>
    <button class="tab-btn" data-tab="tabRaw" onclick="showTab('tabRaw', this)">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16v16H4z"></path><path d="M8 9h8M8 13h8M8 17h4"></path></svg>
      Raw Log
    </button>
  </div>

  <!-- TAB: Live Feed -->
  <div class="tab-panel active" id="tabFeed">
    <div class="panel" id="liveDetectionsPanel">
      <h2>Alert Queue <span class="hint">Wazuh rules + ML fusion</span></h2>
      <div id="banner"></div>
      <div id="tableWrap">
        <div id="rows" class="alert-list"></div>
      </div>
      <div id="emptyState" class="empty-state">
        <div class="icon" style="font-family:var(--mono);opacity:0.4;">[ idle ]</div>
        <div>No detections yet &mdash; this updates the instant an attack fires.</div>
      </div>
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
</main>
<audio id="beep" preload="auto">
  <source src="data:audio/wav;base64,UklGRl9vT19XQVZFZm10IBAAAAABAAEAQB8AAEAfAAABAAgAZGF0YQAAAAA=" type="audio/wav">
</audio>
<script>
const seenKeys = new Set();
const COLORS = {
  critical: "#ff3b5c", high: "#ff9c3d", medium: "#ffd166", low: "#45c7ef",
  rule: "#5b8cff", ml: "#b06bff",
};
const MODEL_COLORS = { lstm: "#5b8cff", bilstm: "#2bdc9a", logbert: "#b06bff" };
const MODEL_NAMES = { lstm: "LSTM", bilstm: "BiLSTM", logbert: "LogBERT" };
let MODEL_THRESHOLDS = { lstm: 11.0, bilstm: 9.7, logbert: 12.1 };

function sevBadge(sev) { return `<span class="badge ${sev}">${sev}</span>`; }

let lastPollData = null;

// Switches which work area is visible. Canvases inside a hidden tab report
// clientWidth 0, so anything chart-based gets redrawn with the latest data
// the instant its tab becomes active again, instead of staying blank.
function showTab(tabId, btnEl) {
  document.querySelectorAll(".tab-btn").forEach(el => el.classList.remove("active"));
  document.querySelectorAll(".tab-panel").forEach(el => el.classList.remove("active"));
  btnEl.classList.add("active");
  document.getElementById(tabId).classList.add("active");
  if (lastPollData) {
    const events = lastPollData.events;
    if (tabId === "tabModels") renderModelCards(events);
    if (tabId === "tabAnalytics") drawTimeline(events);
    if (tabId === "tabInspect") renderInspectionPanel(events);
  }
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
    ctx.strokeStyle = "rgba(255,255,255,0.08)";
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

  ctx.fillStyle = "#e6edf6";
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

// Pick a "nice" axis ceiling (multiple of 2) a bit above the highest value
// we need to plot, so gridlines land on round numbers like the reference.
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

  // horizontal grid lines at nice ticks, like the reference's 0/2/4/6/8/10
  const tickCount = 5;
  ctx.strokeStyle = "rgba(255,255,255,0.06)";
  ctx.lineWidth = 1;
  for (let i = 0; i <= tickCount; i++) {
    const v = (maxVal / tickCount) * i;
    const y = toY(v);
    ctx.beginPath();
    ctx.moveTo(0, y); ctx.lineTo(w, y);
    ctx.stroke();
  }

  // threshold line - plain dashed trip-wire, no glow
  if (threshold) {
    const ty = toY(threshold);
    ctx.save();
    ctx.setLineDash([5, 4]);
    ctx.strokeStyle = "rgba(214,79,79,0.8)";
    ctx.lineWidth = 1.2;
    ctx.beginPath();
    ctx.moveTo(0, ty); ctx.lineTo(w, ty);
    ctx.stroke();
    ctx.restore();
    ctx.setLineDash([]);
  }

  if (points.length === 0) return { maxVal, tickCount };

  // A single point has no line to draw between - plot it as one plain
  // dot (centered horizontally) with its score label, instead of
  // silently skipping the whole render.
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

  // flat, low-opacity fill under the curve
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

  // the score line itself, plain stroke
  ctx.beginPath();
  points.forEach((p, i) => {
    const x = i * stepX, y = toY(p.score);
    if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  });
  ctx.strokeStyle = color;
  ctx.lineWidth = 1.6;
  ctx.stroke();

  // dot at the latest point (most recent score)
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
          <div class="mc-legend"><i></i>${MODEL_NAMES[m]} threshold <span class="mc-status idle" id="status-${m}" style="margin-left:6px;">IDLE</span></div>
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

    // Draw the threshold actually reported by the live alert (adserve's own
    // ml_threshold field), not the static default - so the line on screen
    // always matches what the service is really enforcing right now. Fall
    // back to the static default only before any alert has ever arrived.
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
        note = ` <span style="color:var(--muted);">&mdash; none live yet</span>`;
      }
      countEl.innerHTML = `<b>${n}</b> detections${note}`;
    }
  }
}

// Tabbed Inspection Panel (image-1 tab technique) + glowing live score-range
// bar (image-2 technique, fed with this session's real min/last/max - never
// fabricated offline numbers).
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
  const last = n ? scores[0] : null; // events are newest-first
  const min = n ? Math.min(...scores) : null;
  const max = n ? Math.max(...scores) : null;
  const thr = (matches[0] && matches[0].ml_threshold != null) ? matches[0].ml_threshold : MODEL_THRESHOLDS[m];
  const margin = last != null ? last - thr : null;
  const color = MODEL_COLORS[m];

  const scale = niceCeiling(Math.max(thr, max || 0, 1));
  const pct = v => v == null ? 0 : Math.min(100, Math.max(0, (v / scale) * 100));

  const marginColor = margin == null ? "var(--muted)" : (margin >= 0 ? "var(--critical)" : "var(--good)");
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
        <div style="font-size:10.5px;color:var(--muted);font-family:var(--mono);margin-top:2px;">${marginCaption}</div>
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
        <div style="display:flex;justify-content:space-between;font-size:10px;color:var(--muted);font-family:var(--mono);margin-top:6px;">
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

async function poll() {
  try {
    const res = await fetch("/api/alerts");
    const data = await res.json();
    if (data.model_thresholds) MODEL_THRESHOLDS = data.model_thresholds;
    lastPollData = data;

    document.getElementById("status").textContent = "LIVE · " + new Date().toLocaleTimeString();
    document.getElementById("status").className = "live";

    document.getElementById("statTotal").textContent = data.stats.total;
    document.getElementById("tabCountFeed").textContent = data.stats.total;
    document.getElementById("statCritical").textContent = data.stats.by_severity.critical || 0;
    document.getElementById("statHigh").textContent = data.stats.by_severity.high || 0;
    document.getElementById("statMl").textContent = (data.stats.by_source && data.stats.by_source.ml) || 0;
    document.getElementById("statAr").textContent = data.stats.ar_count || 0;

    const mins = Math.floor(data.uptime_seconds / 60);
    document.getElementById("statUptime").textContent = mins < 1 ? "just now" : (mins + " min ago");

    // severity donut
    const sevSeg = ["critical", "high", "medium", "low"].map(s => ({
      label: s, value: data.stats.by_severity[s] || 0, color: COLORS[s]
    }));
    drawDonut("donutSeverity", sevSeg);
    renderLegend("legendSeverity", sevSeg);

    // source donut
    const srcSeg = [
      { label: "Rule-based (Wazuh)", value: (data.stats.by_source && data.stats.by_source.rule) || 0, color: COLORS.rule },
      { label: "ML (adserve)", value: (data.stats.by_source && data.stats.by_source.ml) || 0, color: COLORS.ml },
    ];
    drawDonut("donutSource", srcSeg);
    renderLegend("legendSource", srcSeg);

    // by attack type bars
    const byAttackDiv = document.getElementById("byAttack");
    byAttackDiv.innerHTML = "";
    const entries = Object.entries(data.stats.by_attack).sort((a, b) => b[1] - a[1]).slice(0, 10);
    const maxCount = entries.length ? entries[0][1] : 1;
    if (entries.length === 0) {
      byAttackDiv.innerHTML = '<div style="color:var(--muted);font-size:13px;">Nothing detected yet.</div>';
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

    // detections table
    const rows = document.getElementById("rows");
    const events = data.events;
    rows.innerHTML = "";
    document.getElementById("emptyState").style.display = events.length ? "none" : "block";
    document.getElementById("tableWrap").style.display = events.length ? "block" : "none";

    for (const ev of events) {
      const key = ev.received_at + ev.rule_id + ev.target_user;
      const card = document.createElement("div");
      card.className = `alert-card sev-${ev.severity}-acc`;
      if (!seenKeys.has(key)) {
        seenKeys.add(key);
        card.className += " new-row";
        showBanner(ev);
      }
      const arTag = ev.ar_eligible ? '<span class="ar-tag">AR</span>' : "";
      const srcTag = `<span class="src-tag ${ev.source}">${ev.source === "ml" ? "ML" : "RULE"}</span>`;
      const scoreNote = ev.ml_score != null ? ` <span style="color:var(--muted);font-family:var(--mono);font-size:11px;">(${ev.ml_score.toFixed(2)})</span>` : "";
      const iconColor = ev.icon_color || "#7d8ea3";
      const iconBadge = `<span class="icon-badge" style="background:${iconColor}22;color:${iconColor};border:1px solid ${iconColor}55">${ev.icon || "??"}</span>`;
      card.innerHTML = `
        <div class="ac-top">
          <div class="ac-left">
            ${iconBadge}
            <span class="attack-name">${ev.attack}</span>
            ${srcTag}${scoreNote}
          </div>
          <div style="display:flex;align-items:center;gap:10px;">
            ${sevBadge(ev.severity)}
            <span class="ac-time">${new Date(ev.received_at).toLocaleTimeString()}</span>
          </div>
        </div>
        <div class="ac-meta">
          <span>Target: <b>${ev.target_user}</b>${arTag}</span>
          <span>Agent: <b>${ev.agent_name || "-"}</b></span>
          <span>Rule: <b>${ev.rule_id}</b></span>
        </div>`;
      rows.appendChild(card);
    }

    drawTimeline(events);
    renderModelCards(events);
    renderRawLog(events);
    renderInspectionPanel(events);
  } catch (e) {
    document.getElementById("status").textContent = "DISCONNECTED · retrying...";
    document.getElementById("status").className = "";
  }
}

function showBanner(ev) {
  const banner = document.getElementById("banner");
  const iconColor = ev.icon_color || "#7d8ea3";
  banner.className = "sev-" + ev.severity;
  banner.style.display = "flex";
  banner.innerHTML = `<span class="icon-badge" style="width:30px;height:24px;font-size:12px;background:${iconColor}22;color:${iconColor};border:1px solid ${iconColor}55">${ev.icon || "??"}</span><span>DETECTED: ${ev.attack} (rule ${ev.rule_id}) &mdash; target: ${ev.target_user}</span>`;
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
    wrap.innerHTML = '<div style="color:var(--muted);font-size:13px;padding:14px;">No raw alert lines yet.</div>';
    return;
  }
  const openKeys = new Set();
  wrap.querySelectorAll("details[open]").forEach(d => openKeys.add(d.dataset.key));

  wrap.innerHTML = events.slice(0, 50).map(ev => {
    const key = ev.received_at + ev.rule_id + ev.target_user;
    const openAttr = openKeys.has(key) ? "open" : "";
    const iconColor = ev.icon_color || "#7d8ea3";
    return `
      <details class="raw-entry" data-key="${key}" ${openAttr}>
        <summary>
          <span class="rt">${new Date(ev.received_at).toLocaleTimeString()}</span>
          <span class="icon-badge" style="background:${iconColor}22;color:${iconColor};border:1px solid ${iconColor}55">${ev.icon || "??"}</span>
          <span>${ev.attack}</span>
          <span style="color:var(--muted);">rule ${ev.rule_id} &middot; ${ev.target_user}</span>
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
    ctx.fillStyle = "#5b8cff";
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
