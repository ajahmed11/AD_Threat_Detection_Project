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

# Offline test-set evaluation (confusion matrix + ROC/PR curve points), frozen at
# the time this was generated. This is reference material for the report/viva -
# it does NOT update live; it answers "how good is this model on held-out data",
# which the live alert stream alone cannot show (no benign-window ground truth
# is available here to compute a live confusion matrix against).
OFFLINE_EVAL = json.loads("""
{"lstm":{"threshold":11.064,"roc_fpr":[0.0,0.006,0.067,0.067,0.084,0.095,0.101,0.101,0.134,0.134,0.279,0.279,0.38,0.385,0.408,0.453,0.48,0.497,0.514,0.531,0.536,0.536,0.615,0.615,0.631,0.648,0.676,0.682,0.693,0.698,0.709,0.771,0.782,0.782,0.827,0.827,0.899,0.944,0.966,1.0],"roc_tpr":[0.0,0.0,0.0,0.231,0.231,0.231,0.231,0.308,0.308,0.385,0.385,0.462,0.462,0.538,0.692,0.692,0.692,0.692,0.692,0.692,0.692,0.769,0.769,0.846,0.846,0.846,0.846,0.846,0.846,0.846,0.846,0.846,0.846,0.923,0.923,1.0,1.0,1.0,1.0,1.0],"pr_recall":[1.0,1.0,1.0,1.0,1.0,0.923,0.923,0.846,0.846,0.846,0.846,0.846,0.846,0.769,0.769,0.769,0.769,0.692,0.692,0.692,0.692,0.462,0.462,0.462,0.462,0.462,0.385,0.385,0.385,0.385,0.385,0.385,0.385,0.308,0.308,0.231,0.077,0.0,0.0,0.0],"pr_precision":[0.068,0.075,0.076,0.078,0.08,0.076,0.078,0.074,0.076,0.078,0.081,0.085,0.089,0.083,0.086,0.089,0.093,0.087,0.092,0.102,0.108,0.081,0.086,0.091,0.097,0.103,0.093,0.1,0.109,0.119,0.132,0.147,0.167,0.154,0.182,0.176,0.077,0.0,0.0,1.0],"confusion":{"tp":4,"fp":22,"fn":9,"tn":157}},"bilstm":{"threshold":9.728,"roc_fpr":[0.0,0.006,0.022,0.022,0.084,0.084,0.106,0.106,0.218,0.218,0.352,0.352,0.358,0.374,0.397,0.413,0.486,0.486,0.508,0.508,0.698,0.698,0.788,0.788,0.821,0.821,0.827,0.827,0.95,0.961,1.0],"roc_tpr":[0.0,0.0,0.0,0.077,0.077,0.308,0.308,0.385,0.385,0.462,0.462,0.538,0.538,0.538,0.538,0.538,0.538,0.615,0.615,0.692,0.692,0.769,0.769,0.846,0.846,0.923,0.923,1.0,1.0,1.0,1.0],"pr_recall":[1.0,1.0,1.0,1.0,1.0,1.0,1.0,0.846,0.846,0.769,0.769,0.769,0.692,0.692,0.692,0.692,0.692,0.692,0.692,0.692,0.615,0.538,0.538,0.538,0.538,0.462,0.462,0.462,0.462,0.462,0.385,0.385,0.385,0.385,0.385,0.308,0.077,0.077,0.077,0.0],"pr_precision":[0.068,0.069,0.071,0.073,0.076,0.077,0.08,0.07,0.072,0.068,0.069,0.072,0.067,0.07,0.073,0.075,0.078,0.082,0.086,0.09,0.083,0.077,0.081,0.086,0.095,0.088,0.095,0.103,0.113,0.125,0.114,0.128,0.147,0.172,0.208,0.2,0.067,0.1,0.2,1.0],"confusion":{"tp":5,"fp":29,"fn":8,"tn":150}},"logbert":{"threshold":11.021,"roc_fpr":[0.0,0.0,0.017,0.017,0.039,0.039,0.061,0.061,0.089,0.089,0.223,0.223,0.385,0.385,0.464,0.464,0.48,0.48,0.626,0.626,0.665,0.682,0.687,0.704,0.704,0.732,0.732,0.939,0.939,0.978,0.989,1.0],"roc_tpr":[0.0,0.077,0.077,0.154,0.154,0.231,0.231,0.308,0.308,0.385,0.385,0.462,0.462,0.538,0.538,0.615,0.615,0.692,0.692,0.769,0.769,0.769,0.769,0.769,0.846,0.846,0.923,0.923,1.0,1.0,1.0,1.0],"pr_recall":[1.0,1.0,1.0,0.923,0.923,0.923,0.923,0.923,0.923,0.923,0.923,0.846,0.769,0.769,0.692,0.692,0.692,0.692,0.692,0.692,0.615,0.538,0.538,0.538,0.462,0.462,0.462,0.462,0.462,0.462,0.385,0.385,0.385,0.385,0.385,0.308,0.308,0.231,0.154,0.0],"pr_precision":[0.068,0.07,0.071,0.068,0.07,0.071,0.074,0.076,0.078,0.081,0.083,0.079,0.076,0.08,0.075,0.078,0.081,0.085,0.089,0.094,0.087,0.08,0.085,0.091,0.083,0.088,0.095,0.103,0.113,0.125,0.114,0.128,0.147,0.172,0.208,0.2,0.267,0.3,0.4,1.0],"confusion":{"tp":5,"fp":16,"fn":8,"tn":163}}}
""")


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
            "offline_eval": OFFLINE_EVAL,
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
    --bg-0: #04060a; --panel: #0d131d; --panel-2: #101826; --panel-3: #0a0f17;
    --border: #1d2838; --border-soft: #17202d; --text: #e6edf6; --muted: #7d8ea3;
    --critical: #ff3b5c; --high: #ff9c3d; --medium: #ffd166; --low: #45c7ef;
    --good: #2bdc9a; --accent: #5b8cff; --accent-2: #b06bff;
    --mono: "Cascadia Code", "Consolas", "SF Mono", monospace;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; height: 100%; }
  body {
    font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
    color: var(--text);
    background:
      linear-gradient(rgba(91,140,255,0.035) 1px, transparent 1px) 0 0 / 100% 42px,
      linear-gradient(90deg, rgba(91,140,255,0.035) 1px, transparent 1px) 0 0 / 42px 100%,
      radial-gradient(1100px 550px at 8% -8%, #11213f 0%, var(--bg-0) 55%),
      radial-gradient(900px 480px at 100% 0%, #241236 0%, transparent 50%),
      var(--bg-0);
  }

  header {
    padding: 18px 30px; display: flex; justify-content: space-between; align-items: center;
    border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 13px; }
  .brand .dot {
    width: 10px; height: 10px; border-radius: 50%; background: var(--good);
    box-shadow: 0 0 0 0 rgba(43,220,154,0.6); animation: live-pulse 1.6s infinite;
  }
  @keyframes live-pulse {
    0% { box-shadow: 0 0 0 0 rgba(43,220,154,0.55); } 70% { box-shadow: 0 0 0 9px rgba(43,220,154,0); }
    100% { box-shadow: 0 0 0 0 rgba(43,220,154,0); }
  }
  .brand h1 { font-size: 18px; margin: 0; font-weight: 700; letter-spacing: 0.3px; }
  .brand .sub { font-size: 11.5px; color: var(--muted); margin-top: 2px; font-family: var(--mono); }
  #clock { font-size: 13px; color: var(--muted); font-family: var(--mono); text-align: right; }
  #status { font-size: 11.5px; color: var(--muted); text-align: right; font-family: var(--mono); }
  #status.live { color: var(--good); }

  main { padding: 22px 30px 44px; max-width: 1700px; margin: 0 auto; }

  .stat-row { display: grid; grid-template-columns: repeat(6, 1fr); gap: 12px; margin-bottom: 18px; }
  .stat-tile {
    background: linear-gradient(150deg, var(--panel), var(--panel-2));
    border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px;
  }
  .stat-tile .label { font-size: 10.5px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.8px; font-family: var(--mono); }
  .stat-tile .value { font-size: 25px; font-weight: 700; margin-top: 5px; font-family: var(--mono); }
  .stat-tile.critical .value { color: var(--critical); }
  .stat-tile.high .value { color: var(--high); }
  .stat-tile.ar .value { color: var(--good); }
  .stat-tile.total .value { color: var(--accent); }
  .stat-tile.mlc .value { color: var(--accent-2); }

  .layout { display: grid; grid-template-columns: 2.1fr 1fr; gap: 18px; }
  .stack { display: flex; flex-direction: column; gap: 18px; }
  .panel {
    background: linear-gradient(180deg, var(--panel), var(--panel-3));
    border: 1px solid var(--border); border-radius: 14px; padding: 18px;
  }
  .panel h2 {
    margin: 0 0 14px; font-size: 12px; color: var(--muted); text-transform: uppercase;
    letter-spacing: 1.1px; font-weight: 700; display: flex; justify-content: space-between; align-items: center;
  }
  .panel h2 .hint { font-size: 10px; color: #566378; text-transform: none; letter-spacing: 0; font-family: var(--mono); }

  #banner {
    display: none; margin-bottom: 16px; padding: 15px 20px; border-radius: 10px;
    font-size: 15.5px; font-weight: 700; font-family: var(--mono);
    animation: pulse 1s ease-in-out 3; align-items: center; gap: 12px;
  }
  @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.55; } }
  .sev-critical { background: rgba(255,59,92,0.13); border: 1px solid var(--critical); color: var(--critical); }
  .sev-high { background: rgba(255,156,61,0.13); border: 1px solid var(--high); color: var(--high); }
  .sev-medium { background: rgba(255,209,102,0.13); border: 1px solid var(--medium); color: var(--medium); }
  .sev-low { background: rgba(69,199,239,0.13); border: 1px solid var(--low); color: var(--low); }

  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 9px 11px; }
  thead th {
    color: var(--muted); font-weight: 600; font-size: 10px; text-transform: uppercase;
    letter-spacing: 0.6px; border-bottom: 1px solid var(--border); font-family: var(--mono);
  }
  tbody tr { border-bottom: 1px solid var(--border-soft); }
  tbody tr:hover { background: rgba(91,140,255,0.04); }
  tr.new-row { animation: flash 1.4s ease-out; }
  @keyframes flash { 0% { background: rgba(91,140,255,0.2); } 100% { background: transparent; } }
  td.mono, td time { font-family: var(--mono); font-size: 12px; color: var(--muted); }
  .badge {
    display: inline-flex; align-items: center; gap: 4px; padding: 3px 9px;
    border-radius: 999px; font-size: 10px; font-weight: 700; text-transform: uppercase;
    letter-spacing: 0.4px; font-family: var(--mono);
  }
  .badge.critical { background: rgba(255,59,92,0.15); color: var(--critical); }
  .badge.high { background: rgba(255,156,61,0.15); color: var(--high); }
  .badge.medium { background: rgba(255,209,102,0.15); color: var(--medium); }
  .badge.low { background: rgba(69,199,239,0.15); color: var(--low); }
  .src-tag { font-size: 9.5px; font-family: var(--mono); padding: 1px 6px; border-radius: 4px; margin-left: 6px; }
  .src-tag.ml { background: rgba(176,107,255,0.15); color: var(--accent-2); }
  .src-tag.rule { background: rgba(91,140,255,0.15); color: var(--accent); }
  .ar-tag {
    display: inline-block; margin-left: 6px; font-size: 9.5px; color: var(--good);
    border: 1px solid var(--good); border-radius: 999px; padding: 1px 6px; font-family: var(--mono);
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

  .eval-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; }
  .eval-col { display: flex; flex-direction: column; gap: 10px; }
  .eval-col h3 {
    margin: 0; font-size: 12px; font-family: var(--mono); font-weight: 700;
    text-align: center; padding-bottom: 2px;
  }
  .cm-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 3px; }
  .cm-cell {
    aspect-ratio: 1.6; display: flex; flex-direction: column; align-items: center;
    justify-content: center; border-radius: 6px; font-family: var(--mono);
  }
  .cm-cell .n { font-size: 17px; font-weight: 700; }
  .cm-cell .l { font-size: 8.5px; color: var(--muted); margin-top: 2px; text-align: center; }
  .cm-metrics { display: flex; justify-content: space-between; font-size: 10.5px; font-family: var(--mono); color: var(--muted); }
  .cm-metrics b { color: var(--text); }
  canvas.curve-canvas { width: 100%; height: 130px; display: block; }
  .curve-legend { display: flex; gap: 12px; justify-content: center; font-size: 10px; font-family: var(--mono); flex-wrap: wrap; }
  .curve-legend span { display: inline-flex; align-items: center; gap: 4px; }
  .curve-legend i { width: 8px; height: 8px; border-radius: 2px; display: inline-block; }

  .live-summary-row { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }
  .live-summary-card {
    border: 1px solid var(--border-soft); border-radius: 10px; padding: 12px 14px;
  }
  .live-summary-card .ls-name { font-weight: 700; font-size: 13px; font-family: var(--mono); margin-bottom: 8px; }
  .live-summary-card .ls-row { display: flex; justify-content: space-between; font-size: 11.5px; padding: 2px 0; color: var(--muted); }
  .live-summary-card .ls-row b { color: var(--text); font-family: var(--mono); }
  .live-caveat { font-size: 11px; color: var(--muted); margin-top: 10px; line-height: 1.5; }

  .bar-row { margin-bottom: 12px; }
  .bar-row .bar-label { display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 5px; }
  .bar-row .bar-label span:last-child { color: var(--muted); font-family: var(--mono); }
  .bar-track { height: 7px; border-radius: 999px; background: rgba(255,255,255,0.06); overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 999px; background: linear-gradient(90deg, var(--accent), var(--accent-2)); transition: width 0.5s ease; }

  .empty-state { text-align: center; padding: 42px 20px; color: var(--muted); font-size: 13px; }
  .empty-state .icon { font-size: 36px; margin-bottom: 8px; opacity: 0.55; }

  .donut-row { display: flex; gap: 18px; align-items: center; }
  .donut-legend { flex: 1; display: flex; flex-direction: column; gap: 6px; }
  .legend-item { display: flex; align-items: center; gap: 7px; font-size: 12px; }
  .legend-swatch { width: 9px; height: 9px; border-radius: 2px; flex-shrink: 0; }
  .legend-item .n { margin-left: auto; color: var(--muted); font-family: var(--mono); }

  .model-card {
    position: relative;
    border: 1px solid var(--border-soft);
    border-left: 3px solid var(--mc-color, var(--accent));
    border-radius: 8px;
    padding: 14px 16px 12px;
    margin-bottom: 12px;
    background:
      linear-gradient(90deg, color-mix(in srgb, var(--mc-color, var(--accent)) 7%, transparent), transparent 40%),
      linear-gradient(160deg, var(--panel), var(--panel-3));
    overflow: hidden;
    transition: box-shadow .25s ease, border-color .25s ease;
  }
  .model-card::before, .model-card::after {
    content: ""; position: absolute; width: 9px; height: 9px;
    border-top: 1px solid color-mix(in srgb, var(--mc-color, var(--accent)) 65%, transparent);
    opacity: .7; pointer-events: none;
  }
  .model-card::before { top: 0; right: 0; border-right: 1px solid color-mix(in srgb, var(--mc-color, var(--accent)) 65%, transparent); }
  .model-card::after  { bottom: 0; left: 0; border-bottom: 1px solid color-mix(in srgb, var(--mc-color, var(--accent)) 65%, transparent); transform: none; }
  .model-card:last-child { margin-bottom: 0; }
  .model-card.mc-live {
    box-shadow: 0 0 0 1px color-mix(in srgb, var(--mc-color, var(--accent)) 28%, transparent),
                0 0 22px -6px color-mix(in srgb, var(--mc-color, var(--accent)) 60%, transparent);
  }
  .model-card .mc-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 2px; }
  .model-card .mc-id { display: flex; align-items: center; gap: 8px; }
  .model-card .mc-name {
    font-weight: 700; font-size: 12.5px; font-family: var(--mono);
    letter-spacing: 1.2px; text-transform: uppercase; color: var(--mc-color, var(--text));
    text-shadow: 0 0 12px color-mix(in srgb, var(--mc-color, var(--accent)) 45%, transparent);
  }
  .model-card .mc-status {
    font-family: var(--mono); font-size: 9px; letter-spacing: 1px; font-weight: 700;
    padding: 2px 7px; border-radius: 20px; border: 1px solid currentColor;
  }
  .model-card .mc-status.idle { color: var(--muted); opacity: .75; }
  .model-card .mc-status.live {
    color: var(--mc-color, var(--good)); animation: mc-live-blink 1.8s infinite;
  }
  @keyframes mc-live-blink { 0%,100% { opacity: 1; } 50% { opacity: .55; } }
  .model-card .mc-meta { font-size: 10px; color: var(--muted); font-family: var(--mono); letter-spacing: .3px; }
  .model-card .mc-body { display: flex; align-items: flex-end; justify-content: space-between; margin: 8px 0 4px; }
  .model-card .mc-score { font-family: var(--mono); line-height: 1; }
  .model-card .mc-score .n { font-size: 26px; font-weight: 700; }
  .model-card .mc-score .u { font-size: 10px; color: var(--muted); margin-left: 4px; letter-spacing: .5px; }
  .model-card .mc-delta { font-family: var(--mono); font-size: 10.5px; text-align: right; }
  .model-card .mc-count { font-size: 11px; color: var(--muted); margin-top: 6px; }
  .model-card .mc-count b { color: var(--text); }

  canvas#timeline { width: 100%; height: 64px; display: block; }
  .model-canvas {
    width: 100%; height: 56px; display: block; margin-top: 2px;
    background:
      linear-gradient(rgba(255,255,255,0.025) 1px, transparent 1px) 0 0 / 100% 14px,
      linear-gradient(90deg, rgba(255,255,255,0.025) 1px, transparent 1px) 0 0 / 11% 100%;
    border-radius: 4px;
  }

  ::-webkit-scrollbar { width: 8px; height: 8px; }
  ::-webkit-scrollbar-thumb { background: var(--border); border-radius: 4px; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span class="dot"></span>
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

  <div class="layout">
    <div class="stack">
      <div class="panel">
        <h2>Live Detections <span class="hint">Wazuh rules + ML fusion</span></h2>
        <div id="banner"></div>
        <div id="tableWrap">
          <table>
            <thead>
              <tr><th>Time</th><th>Detection</th><th>Severity</th><th>Target</th><th>Agent</th><th>Rule</th></tr>
            </thead>
            <tbody id="rows"></tbody>
          </table>
        </div>
        <div id="emptyState" class="empty-state">
          <div class="icon" style="font-family:var(--mono);opacity:0.4;">[ idle ]</div>
          <div>No detections yet &mdash; this updates the instant an attack fires.</div>
        </div>
      </div>

      <div class="panel">
        <h2>Model Score Monitor <span class="hint">live anomaly score vs. threshold</span></h2>
        <div id="modelCards"></div>
      </div>
    </div>

    <div class="stack">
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

  <div class="panel" style="margin-top:18px;">
    <h2>Live Session Summary <span class="hint">this run only &mdash; not a confusion matrix, see caveat below</span></h2>
    <div class="live-summary-row" id="liveSummary"></div>
    <div class="live-caveat">
      This panel counts real alerts from this running session only. It is <b>not</b> a live confusion
      matrix: the dashboard sees alerts, not which windows were truly benign vs. attack, so it has no
      way to count live false negatives or true negatives on its own. The panel below (Offline Model
      Evaluation) is the validated, ground-truth-backed performance measure for the report/viva.
    </div>
  </div>

  <div class="panel" style="margin-top:18px;">
    <h2>Offline Model Evaluation <span class="hint">held-out test set &mdash; frozen reference, matches deployed config</span></h2>
    <div class="eval-grid" id="evalGrid"></div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:18px;">
      <div>
        <canvas class="curve-canvas" id="rocCanvas"></canvas>
        <div class="curve-legend" id="rocLegend"></div>
      </div>
      <div>
        <canvas class="curve-canvas" id="prCanvas"></canvas>
        <div class="curve-legend" id="prLegend"></div>
      </div>
    </div>
  </div>

  <div class="panel" style="margin-top:18px;">
    <h2>Raw Alert Log <span class="hint">exact JSON Wazuh/adserve wrote &mdash; newest first, click to expand</span></h2>
    <div id="rawLog"></div>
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

function drawModelSparkline(canvas, points, threshold, color) {
  const ctx = canvas.getContext("2d");
  const w = canvas.width = canvas.clientWidth;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);
  if (points.length === 0 && !threshold) return;

  const scores = points.map(p => p.score);
  const maxVal = Math.max(threshold || 0, ...scores, 1) * 1.15;
  const minVal = 0;
  const pad = 6;

  const toY = v => h - pad - ((v - minVal) / (maxVal - minVal)) * (h - pad * 2);

  // threshold line - glowing red "trip wire"
  if (threshold) {
    const ty = toY(threshold);
    ctx.save();
    ctx.shadowColor = "rgba(255,59,92,0.65)";
    ctx.shadowBlur = 5;
    ctx.setLineDash([5, 4]);
    ctx.strokeStyle = "rgba(255,80,96,0.75)";
    ctx.lineWidth = 1.2;
    ctx.beginPath();
    ctx.moveTo(0, ty); ctx.lineTo(w, ty);
    ctx.stroke();
    ctx.restore();
    ctx.setLineDash([]);
    ctx.fillStyle = "rgba(255,110,130,0.55)";
    ctx.font = "8px monospace";
    ctx.fillText("THR", 2, Math.max(9, ty - 3));
  }

  if (points.length === 0) return;

  // A single point has no line to draw between - plot it as one glowing
  // dot (centered horizontally) with its score label, instead of
  // silently skipping the whole render.
  if (points.length === 1) {
    const p = points[0];
    const x = w / 2;
    const y = toY(p.score);
    ctx.save();
    ctx.shadowColor = color;
    ctx.shadowBlur = 10;
    ctx.beginPath();
    ctx.arc(x, y, 4.5, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.fill();
    ctx.restore();
    ctx.beginPath();
    ctx.arc(x, y, 8, 0, Math.PI * 2);
    ctx.strokeStyle = color + "55";
    ctx.lineWidth = 1;
    ctx.stroke();
    ctx.fillStyle = color;
    ctx.font = "10px monospace";
    ctx.textAlign = "center";
    ctx.fillText(p.score.toFixed(2), x, Math.max(10, y - 10));
    ctx.textAlign = "left";
    return;
  }

  const stepX = w / (points.length - 1);

  // glowing filled area under the curve (radar-sweep feel)
  ctx.beginPath();
  points.forEach((p, i) => {
    const x = i * stepX, y = toY(p.score);
    if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  });
  ctx.lineTo((points.length - 1) * stepX, h - pad);
  ctx.lineTo(0, h - pad);
  ctx.closePath();
  const grad = ctx.createLinearGradient(0, 0, 0, h - pad);
  grad.addColorStop(0, color + "33");
  grad.addColorStop(1, color + "00");
  ctx.fillStyle = grad;
  ctx.fill();

  // the score line itself, with a soft glow
  ctx.save();
  ctx.shadowColor = color;
  ctx.shadowBlur = 6;
  ctx.beginPath();
  points.forEach((p, i) => {
    const x = i * stepX, y = toY(p.score);
    if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  });
  ctx.strokeStyle = color;
  ctx.lineWidth = 2;
  ctx.stroke();
  ctx.restore();

  // dots for alerting points
  points.forEach((p, i) => {
    if (!p.alert) return;
    const x = i * stepX, y = toY(p.score);
    ctx.save();
    ctx.shadowColor = color;
    ctx.shadowBlur = 7;
    ctx.beginPath();
    ctx.arc(x, y, 3, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.fill();
    ctx.restore();
  });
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
          <span class="mc-status idle" id="status-${m}">IDLE</span>
        </div>
        <div class="mc-meta" id="meta-${m}">threshold ${MODEL_THRESHOLDS[m].toFixed(2)}</div>
        <div class="mc-body">
          <div class="mc-score" id="score-${m}"><span class="n">&mdash;</span><span class="u">score</span></div>
          <div class="mc-delta" id="delta-${m}"></div>
        </div>
        <canvas class="model-canvas" id="spark-${m}" height="56"></canvas>
        <div class="mc-count" id="count-${m}">0 detections</div>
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
    if (canvas) drawModelSparkline(canvas, pts, liveThreshold, MODEL_COLORS[m]);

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
    const deltaEl = document.getElementById(`delta-${m}`);
    if (scoreEl) {
      const margin = lastScore != null ? lastScore - liveThreshold : null;
      let color = "var(--text)";
      if (margin != null) color = margin >= 0 ? "var(--critical)" : (margin > -0.5 ? "var(--high)" : "var(--good)");
      scoreEl.innerHTML = `<span class="n" style="color:${color}">${lastScore != null ? lastScore.toFixed(2) : "&mdash;"}</span><span class="u">score</span>`;
      if (deltaEl) {
        deltaEl.innerHTML = margin != null
          ? `<span style="color:${margin >= 0 ? 'var(--critical)' : 'var(--muted)'}">${margin >= 0 ? '▲' : '▽'} ${Math.abs(margin).toFixed(2)} ${margin >= 0 ? 'over' : 'under'} thr</span>`
          : "";
      }
    }

    const countEl = document.getElementById(`count-${m}`);
    if (countEl) {
      let note = "";
      if (n === 0 && m === "logbert") {
        note = ` <span style="color:var(--muted);">&mdash; no alert has ever crossed threshold ${liveThreshold.toFixed(2)} live (see report limitations)</span>`;
      }
      countEl.innerHTML = `<b>${n}</b> detections &middot; last score <b>${n ? lastScore.toFixed(2) : "—"}</b>${note}`;
    }
  }
}

let evalBuilt = false;

function renderOfflineEval(offlineEval) {
  if (evalBuilt || !offlineEval) return;
  evalBuilt = true;

  const grid = document.getElementById("evalGrid");
  grid.innerHTML = Object.keys(MODEL_NAMES).map(m => {
    const e = offlineEval[m];
    if (!e) return "";
    const c = e.confusion;
    const total = c.tp + c.fp + c.fn + c.tn;
    const cellStyle = (n, good) => {
      const frac = total ? n / total : 0;
      const col = good ? "43,220,154" : "255,59,92";
      return `background:rgba(${col},${0.08 + frac * 0.55});border:1px solid rgba(${col},0.3)`;
    };
    return `
      <div class="eval-col">
        <h3 style="color:${MODEL_COLORS[m]}">${MODEL_NAMES[m]} <span style="color:var(--muted);font-weight:400;">(thr ${e.threshold})</span></h3>
        <div class="cm-grid">
          <div class="cm-cell" style="${cellStyle(c.tn, true)}"><span class="n">${c.tn}</span><span class="l">true negative</span></div>
          <div class="cm-cell" style="${cellStyle(c.fp, false)}"><span class="n">${c.fp}</span><span class="l">false positive</span></div>
          <div class="cm-cell" style="${cellStyle(c.fn, false)}"><span class="n">${c.fn}</span><span class="l">false negative</span></div>
          <div class="cm-cell" style="${cellStyle(c.tp, true)}"><span class="n">${c.tp}</span><span class="l">true positive</span></div>
        </div>
        <div class="cm-metrics">
          <span>P <b>${(c.tp/(c.tp+c.fp)||0).toFixed(2)}</b></span>
          <span>R <b>${(c.tp/(c.tp+c.fn)||0).toFixed(2)}</b></span>
          <span>FPR <b>${(c.fp/(c.fp+c.tn)||0).toFixed(2)}</b></span>
        </div>
      </div>`;
  }).join("");

  drawCurveSet("rocCanvas", "rocLegend", offlineEval, "roc_fpr", "roc_tpr", "FPR", "TPR", true);
  drawCurveSet("prCanvas", "prLegend", offlineEval, "pr_recall", "pr_precision", "Recall", "Precision", false);
}

function drawCurveSet(canvasId, legendId, offlineEval, xKey, yKey, xLabel, yLabel, diagonal) {
  const canvas = document.getElementById(canvasId);
  const w = canvas.width = canvas.clientWidth;
  const h = canvas.height = 150;
  const ctx = canvas.getContext("2d");
  const pad = 24;
  ctx.clearRect(0, 0, w, h);

  // axes
  ctx.strokeStyle = "rgba(255,255,255,0.12)"; ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(pad, 4); ctx.lineTo(pad, h - pad); ctx.lineTo(w - 4, h - pad);
  ctx.stroke();
  ctx.fillStyle = "#7d8ea3"; ctx.font = "9px monospace";
  ctx.fillText(xLabel, w - 32, h - 6);
  ctx.save(); ctx.translate(8, pad + 4); ctx.rotate(-Math.PI/2); ctx.fillText(yLabel, 0, 0); ctx.restore();

  const toX = v => pad + v * (w - pad - 8);
  const toY = v => (h - pad) - v * (h - pad - 10);

  if (diagonal) {
    ctx.setLineDash([3, 3]); ctx.strokeStyle = "rgba(255,255,255,0.18)";
    ctx.beginPath(); ctx.moveTo(toX(0), toY(0)); ctx.lineTo(toX(1), toY(1)); ctx.stroke();
    ctx.setLineDash([]);
  }

  for (const m of Object.keys(MODEL_NAMES)) {
    const e = offlineEval[m];
    if (!e) continue;
    const xs = e[xKey], ys = e[yKey];
    ctx.beginPath();
    xs.forEach((x, i) => {
      const px = toX(x), py = toY(ys[i]);
      if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
    });
    ctx.strokeStyle = MODEL_COLORS[m]; ctx.lineWidth = 1.6;
    ctx.stroke();
  }

  const legend = document.getElementById(legendId);
  legend.innerHTML = Object.keys(MODEL_NAMES).map(m =>
    `<span><i style="background:${MODEL_COLORS[m]}"></i>${MODEL_NAMES[m]}</span>`).join("");
}

function renderLiveSummary(events) {
  const wrap = document.getElementById("liveSummary");
  wrap.innerHTML = Object.keys(MODEL_NAMES).map(m => {
    const matches = events.filter(e => e.ml_model === m && e.ml_score != null);
    const n = matches.length;
    const scores = matches.map(e => e.ml_score);
    const mean = n ? (scores.reduce((a,b) => a+b, 0) / n).toFixed(2) : "—";
    const max = n ? Math.max(...scores).toFixed(2) : "—";
    const thr = (matches[0] && matches[0].ml_threshold != null) ? matches[0].ml_threshold.toFixed(2) : MODEL_THRESHOLDS[m].toFixed(2);
    return `
      <div class="live-summary-card">
        <div class="ls-name" style="color:${MODEL_COLORS[m]}">${MODEL_NAMES[m]}</div>
        <div class="ls-row"><span>Alerts this session</span><b>${n}</b></div>
        <div class="ls-row"><span>Mean score</span><b>${mean}</b></div>
        <div class="ls-row"><span>Max score</span><b>${max}</b></div>
        <div class="ls-row"><span>Threshold</span><b>${thr}</b></div>
      </div>`;
  }).join("");
}

async function poll() {
  try {
    const res = await fetch("/api/alerts");
    const data = await res.json();
    if (data.model_thresholds) MODEL_THRESHOLDS = data.model_thresholds;

    document.getElementById("status").textContent = "LIVE · " + new Date().toLocaleTimeString();
    document.getElementById("status").className = "live";

    document.getElementById("statTotal").textContent = data.stats.total;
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
      const tr = document.createElement("tr");
      if (!seenKeys.has(key)) {
        seenKeys.add(key);
        tr.className = "new-row";
        showBanner(ev);
      }
      const arTag = ev.ar_eligible ? '<span class="ar-tag">AR</span>' : "";
      const srcTag = `<span class="src-tag ${ev.source}">${ev.source === "ml" ? "ML" : "RULE"}</span>`;
      const scoreNote = ev.ml_score != null ? ` <span style="color:var(--muted);font-family:var(--mono);font-size:11px;">(${ev.ml_score.toFixed(2)})</span>` : "";
      const iconColor = ev.icon_color || "#7d8ea3";
      const iconBadge = `<span class="icon-badge" style="background:${iconColor}22;color:${iconColor};border:1px solid ${iconColor}55">${ev.icon || "??"}</span>`;
      tr.innerHTML = `
        <td class="mono">${new Date(ev.received_at).toLocaleTimeString()}</td>
        <td><span class="attack-cell">${iconBadge}<span>${ev.attack}</span>${srcTag}${scoreNote}</span></td>
        <td>${sevBadge(ev.severity)}</td>
        <td>${ev.target_user} ${arTag}</td>
        <td class="mono">${ev.agent_name || "-"}</td>
        <td class="mono">${ev.rule_id}</td>`;
      rows.appendChild(tr);
    }

    drawTimeline(events);
    renderModelCards(events);
    renderRawLog(events);
    renderLiveSummary(events);
    renderOfflineEval(data.offline_eval);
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
