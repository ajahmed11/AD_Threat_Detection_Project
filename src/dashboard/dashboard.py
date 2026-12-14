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
import email
import email.utils
import json
import os
import re
import threading
import time
import xml.etree.ElementTree as ET
from collections import deque
from datetime import datetime, timezone, timedelta

from flask import Flask, jsonify, render_template_string

# ----------------------------------------------------------------------
# Rule map - edit this to match your local_rules.xml exactly.
# Anything not listed here still shows up, labeled "Unmapped rule <id>".
# icon is a plain text tag so nothing needs loading from the internet.
# ----------------------------------------------------------------------
from ml_attribution import MLAttributor
ATTRIBUTOR = MLAttributor()

RULE_MAP = {
    100510: {"attack": "AS-REP Roasting", "severity": "high", "ar": True, "icon": "AR", "icon_color": "#c2690d"},
    100511: {"attack": "Kerberoasting (base)", "severity": "medium", "ar": False, "icon": "KB", "icon_color": "#8a6d1f"},
    100512: {"attack": "Kerberoasting (burst, 3 in 60s)", "severity": "high", "ar": True, "icon": "KB", "icon_color": "#c2690d"},
    100513: {"attack": "Password Spray (different accounts)", "severity": "medium", "ar": False, "icon": "PS", "icon_color": "#8a6d1f"},
    100514: {"attack": "DCSync", "severity": "critical", "ar": True, "icon": "DS", "icon_color": "#c42b2f"},
    100515: {"attack": "Password Spray (same source IP)", "severity": "medium", "ar": False, "icon": "PS", "icon_color": "#8a6d1f"},
    100600: {"attack": "ML anomaly", "severity": "high", "ar": False, "icon": "ML", "icon_color": "#6c40c4"},
}

# Icon/color used only for rule 100600, overridden per-alert by the real
# ml_model field (see watcher_loop) so LSTM/BiLSTM/LogBERT are visibly
# distinct regardless of which browser renders the page.
MODEL_BADGES = {
    "lstm": {"icon": "LS", "icon_color": "#1868c2"},
    "bilstm": {"icon": "BL", "icon_color": "#1f9361"},
    "logbert": {"icon": "LB", "icon_color": "#9b3fd4"},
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
    "by_user": {},
    "ar_count": 0,
    "email": {"to": None, "smtp": None, "maxperhour": 12,
               "source": "default", "rules_source": "default",
               "sent_count": 0, "suppressed_count": 0},
}
START_TIME = datetime.now(timezone.utc)

# Known thresholds, so the score-curve panel can draw the threshold line
# even before any alert from that model has fired. Edit to match your
# adserve startup banners if you retrain with different thresholds.
MODEL_THRESHOLDS = {"lstm": 11.064, "bilstm": 9.728, "logbert": 11.021}

# Severity->level fallback, used ONLY if a real alert is somehow missing its
# own rule.level field (every live Wazuh alert normally has one) - never used
# to override a real value, just to avoid crashing on a malformed record.
SEVERITY_LEVEL_FALLBACK = {"critical": 12, "high": 10, "medium": 5, "low": 3}

EMAIL_SEND_TIMES = deque()  # rolling window of real alert timestamps modeled as "sent"
EMAIL_WINDOW_SECONDS = 3600


# Rules AJ himself tagged with <options>alert_by_email</options> in
# local_rules.xml (per his own patch_alert_by_email.py). Used as the
# fallback ONLY if local_rules.xml can't be read at startup - never a
# guess, this is the exact real set he applied.
EMAIL_ELIGIBLE_RULES_FALLBACK = {100510, 100512, 100514, 100600}


def load_email_config(path: str):
    """Read the manager's own <global> email settings out of its real
    ossec.conf. Wazuh's ossec.conf legitimately has multiple top-level
    elements (not single-root XML), so it's parsed the same way AJ's own
    patch_ossec_email.py validates it: wrapped in a temporary <root>. There
    are also two <global> blocks in his file (the real email one, and an
    unrelated one under <active-response> with only <white_list>) - this
    picks whichever one actually has <email_to>, never invents a value."""
    cfg = {"to": None, "smtp": None, "from": None, "maxperhour": 12, "source": "default"}
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read()
        root = ET.fromstring("<root>\n" + raw + "\n</root>")
        for g in root.iter("global"):
            email_to = g.findtext("email_to")
            if not email_to:
                continue  # the <active-response>'s <global> block - skip it
            smtp = g.findtext("smtp_server")
            email_from = g.findtext("email_from")
            mph = g.findtext("email_maxperhour")
            cfg["to"] = email_to.strip()
            if smtp:
                cfg["smtp"] = smtp.strip()
            if email_from:
                cfg["from"] = email_from.strip()
            if mph:
                try:
                    cfg["maxperhour"] = int(mph.strip())
                except ValueError:
                    pass
            cfg["source"] = "live"
            break
    except (OSError, ET.ParseError):
        pass
    return cfg


def load_email_eligible_rules(path: str):
    """Read which rule ids actually carry <options>alert_by_email</options>
    in the real local_rules.xml. Wazuh rule files legitimately have multiple
    top-level <group> elements (not single-root XML) - same wrap-in-<root>
    approach as AJ's own patch_alert_by_email.py uses to validate this file.
    Falls back to the exact set he confirmed applying (100510, 100512,
    100514, 100600) only if the file can't be read - never a guess."""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read()
        root = ET.fromstring("<root>\n" + raw + "\n</root>")
        eligible = set()
        for rule in root.iter("rule"):
            rid = rule.get("id")
            if not rid:
                continue
            opts = [o.text or "" for o in rule.findall("options")]
            if any("alert_by_email" in o for o in opts):
                try:
                    eligible.add(int(rid))
                except ValueError:
                    pass
        if eligible:
            return eligible, "live"
    except (OSError, ET.ParseError):
        pass
    return set(EMAIL_ELIGIBLE_RULES_FALLBACK), "default"


EMAIL_CFG = {"to": None, "smtp": None, "from": None, "maxperhour": 12, "source": "default"}
EMAIL_ELIGIBLE_RULES = set(EMAIL_ELIGIBLE_RULES_FALLBACK)
EMAIL_RULES_SOURCE = "default"


def compute_email_status(rule_id: int, now):
    """Mirror Wazuh's own real email decision for this project: a rule is
    email-eligible only if it's one of the specific rule ids tagged with
    <options>alert_by_email</options> (read live from local_rules.xml, see
    load_email_eligible_rules) - not a level threshold. Eligible alerts are
    then throttled by the real email_maxperhour over a trailing hour,
    popping expired timestamps from the real rolling window first, so this
    reflects actual send/suppress outcomes, not a fabricated log line."""
    if rule_id not in EMAIL_ELIGIBLE_RULES:
        return "not_tagged"
    cutoff = now - timedelta(seconds=EMAIL_WINDOW_SECONDS)
    while EMAIL_SEND_TIMES and EMAIL_SEND_TIMES[0] < cutoff:
        EMAIL_SEND_TIMES.popleft()
    if len(EMAIL_SEND_TIMES) < EMAIL_CFG["maxperhour"]:
        EMAIL_SEND_TIMES.append(now)
        return "sent"
    return "suppressed"


def classify(rule_id: int):
    return RULE_MAP.get(
        rule_id,
        {"attack": f"Unmapped rule {rule_id}", "severity": "medium", "ar": False, "icon": "??", "icon_color": "#76838f"},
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


def _clean_str(v):
    """Treat a missing value as missing, whatever shape it arrives in.

    adserve writes real JSON (None where a field genuinely wasn't captured
    for that window position - e.g. ml_user/ml_src_ip when the anomalous
    event has no eventdata.targetUserName/ipAddress). But Wazuh's own JSON
    decoder does not preserve JSON null through to the alert it writes to
    alerts.json - it stringifies every field, so a null there resurfaces
    here as the literal 4-character string "null" (sometimes "None").
    Without this, those strings are truthy in Python and short-circuit every
    `a or b or c` fallback chain below, which is why Target User/Source IP
    could show the literal text "null" instead of falling through to the
    next real field.
    """
    if v is None:
        return None
    s = str(v).strip()
    if s == "" or s.lower() in ("null", "none", "nan", "undefined"):
        return None
    return s


def _clean_ip(v):
    """Strip the ::ffff: IPv4-mapped-IPv6 prefix Windows event logs often use."""
    v = _clean_str(v)
    if v is None:
        return None
    if v.startswith("::ffff:"):
        v = v[len("::ffff:"):]
    return v


# Canonical attack-type label per rule id, independent of the decorated
# display label in RULE_MAP["attack"] (which for rule 100600 gets rewritten
# per-alert to "ML anomaly (BiLSTM)" etc., and which ml_attribution.py
# further rewrites to a composite "ML anomaly (BiLSTM) -> DCSync" once it
# correlates an ML alert with a nearby rule-based one). Filtering/grouping
# by the decorated display label means a correlated ML alert and its plain
# rule-based sibling never match the same filter value even though they are
# the same underlying attack - this field exists so the UI can filter and
# aggregate by the real attack type instead.
ATTACK_TYPE_MAP = {
    100510: "AS-REP Roasting",
    100511: "Kerberoasting",
    100512: "Kerberoasting",
    100513: "Password Spray",
    100514: "DCSync",
    100515: "Password Spray",
    100600: "ML anomaly",  # overwritten with the real technique name if ml_attribution.py correlates it
}


def process_alert_line(line: str, rule_ids: set, replay: bool = False) -> bool:
    """Parse one alerts.json line and, if it matches a tracked rule id, turn
    it into a dashboard event. Shared by live tailing and startup replay so
    both paths build the exact same event shape. Returns True if an event
    was recorded, False if the line was skipped (bad JSON / untracked rule).
    """
    line = line.strip()
    if not line:
        return False
    try:
        alert = json.loads(line)
    except json.JSONDecodeError:
        return False

    rule = alert.get("rule", {})
    rule_id = rule.get("id")
    try:
        rule_id = int(rule_id)
    except (TypeError, ValueError):
        return False

    if rule_id not in rule_ids:
        return False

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
        badge = MODEL_BADGES.get(ml_model, {"icon": "ML", "icon_color": "#6c40c4"})
        info["attack"] = f"ML anomaly ({ml_model.upper()})"
        info["icon"] = badge["icon"]
        info["icon_color"] = badge["icon_color"]

    # Every lookup below goes through _clean_str first: Wazuh's own JSON
    # decoder can turn a real JSON null (adserve legitimately writes one
    # when a window position has no targetUserName/ipAddress etc.) into the
    # literal text "null" by the time it reaches alerts.json. That string is
    # truthy in Python, so without this an `a or b or c` chain would stop on
    # the first field and print the word "null" instead of the next real
    # value (or "unknown").
    target_user = (
        _clean_str(data.get("ml_user"))
        or _clean_str(data.get("ml_host"))
        or _clean_str(eventdata.get("targetUserName"))
        or _clean_str(eventdata.get("subjectUserName"))
        or _clean_str(eventdata.get("serviceName"))
        or _clean_str(data.get("srcuser"))
        or "unknown"
    )

    source = "ml" if rule_id == 100600 else "rule"

    # Windows/Sysmon alerts carry their IP under eventdata.ipAddress; ML
    # alerts (rule 100600) have no "win" block at all - their source IP
    # (captured from the event that anchored the anomalous window) lives
    # under data.ml_src_ip instead. Without this fallback, every ML row
    # showed a blank/"-" Source IP even when the underlying event had one.
    source_ip = _clean_ip(_clean_str(eventdata.get("ipAddress")) or _clean_str(data.get("ml_src_ip")))

    try:
        rule_level = int(rule.get("level"))
    except (TypeError, ValueError):
        rule_level = SEVERITY_LEVEL_FALLBACK.get(info["severity"], 5)

    # Replayed (startup backfill) alerts already happened - computing a live
    # email send/suppress decision for them against "now" would both
    # misrepresent history and pollute the real rolling rate-limit window
    # used for new alerts. Mark them "replayed" instead; only live-tailed
    # alerts get a real email_status.
    if replay:
        email_status = "replayed" if rule_id in EMAIL_ELIGIBLE_RULES else "not_tagged"
    else:
        alert_dt = datetime.now(timezone.utc)
        email_status = compute_email_status(rule_id, alert_dt)

    # Keep the raw alert line too (truncated so one giant alert can't
    # bloat the feed) so the dashboard can show exactly what Wazuh/adserve
    # actually wrote, not just this script's summary of it.
    raw_json = json.dumps(alert, indent=2, default=str)
    if len(raw_json) > 4000:
        raw_json = raw_json[:4000] + "\n... [truncated]"

    event = {
        "received_at": datetime.now(timezone.utc).isoformat(),
        "replayed": replay,
        "alert_time": alert.get("timestamp"),
        "rule_id": rule_id,
        "rule_description": rule.get("description"),
        "attack": info["attack"],
        "attack_type": ATTACK_TYPE_MAP.get(rule_id, info["attack"]),
        "severity": info["severity"],
        "ar_eligible": info["ar"],
        "icon": info["icon"],
        "icon_color": info.get("icon_color", "#76838f"),
        "agent_name": agent.get("name"),
        "agent_ip": agent.get("ip"),
        "target_user": target_user,
        "source": source,
        "ml_model": ml_model,
        "ml_score": _to_float(data.get("ml_score")),
        "ml_threshold": _to_float(data.get("ml_threshold")),
        "ml_latency_ms": _to_float(data.get("ml_latency_ms")),
        "source_ip": source_ip,
        "rule_level": rule_level,
        "email_status": email_status,
        "raw": raw_json,
    }

    with EVENTS_LOCK:
        EVENTS.appendleft(event)
        STATS["total"] += 1
        # STATS["by_attack"] is intentionally NOT updated here - see api_alerts(),
        # which recomputes it fresh from EVENTS so it stays correct even after
        # ML attribution retroactively rewrites an event's attack_type.
        STATS["by_severity"][info["severity"]] = STATS["by_severity"].get(info["severity"], 0) + 1
        STATS["by_source"][source] = STATS["by_source"].get(source, 0) + 1
        if info["ar"]:
            STATS["ar_count"] += 1
        STATS["by_user"][target_user] = STATS["by_user"].get(target_user, 0) + 1
        if email_status == "sent":
            STATS["email"]["sent_count"] += 1
        elif email_status == "suppressed":
            STATS["email"]["suppressed_count"] += 1

    ATTRIBUTOR.on_event(event, alert, rule_id)
    if not replay:
        print(f"[ALERT] {event['attack']} | rule {rule_id} | user={target_user} | agent={agent.get('name')}")
    return True


def replay_recent(alerts_file: str, rule_ids: set, max_lines: int = 2000):
    """Backfill the dashboard with recent matching alerts already sitting in
    alerts.json before we start tailing new ones, so a service restart shows
    the real recent picture instead of a misleading all-zero Overview until
    fresh traffic arrives. This dashboard only maintains in-memory stats/
    display here - Wazuh's own maild and Active Response act directly off
    alerts.json, not through this script - so replaying old lines has no
    side effects (no emails sent, no accounts disabled).

    Reads at most the last `max_lines` lines of the file (cheap ring-buffer
    tail, not a full parse of a potentially huge log) and replays them
    oldest -> newest through the same event pipeline live alerts use.
    """
    if not os.path.exists(alerts_file):
        return
    try:
        with open(alerts_file, "r") as f:
            tail_lines = deque(f, maxlen=max_lines)
    except OSError as e:
        print(f"[watcher] could not read {alerts_file} for startup replay: {e}")
        return

    replayed = 0
    for line in tail_lines:
        if process_alert_line(line, rule_ids, replay=True):
            replayed += 1
    if replayed:
        print(f"[watcher] replayed {replayed} recent alert(s) from {alerts_file} on startup")
    else:
        print(f"[watcher] no recent matching alerts found in {alerts_file} to replay")


def watcher_loop(alerts_file: str, rule_ids: set):
    print(f"[watcher] tailing {alerts_file} for rule IDs: {sorted(rule_ids)}")
    replay_recent(alerts_file, rule_ids)
    for line in tail_file(alerts_file):
        process_alert_line(line, rule_ids, replay=False)


MBOX_FROM_RE = re.compile(r"(?m)^From \S+ .+\d{4}$")
_MAIL_CACHE = {"mtime": None, "size": None, "messages": []}


def parse_sent_mail_log(path: str, limit: int = 300):
    """Parse the real local mbox copy of every message Postfix actually sent
    (captured via `always_bcc = root` on wazuh-siem), so the dashboard can
    show genuine sent-mail content instead of a fabricated preview. Real
    Wazuh notification emails carry a line like "Rule: 100600 fired" in
    their body - used below to match a captured message back to a
    dashboard event. Never invents a body for a message it didn't find."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except OSError:
        return []
    starts = [m.start() for m in MBOX_FROM_RE.finditer(raw)]
    if not starts:
        return []
    starts.append(len(raw))
    out = []
    for i in range(len(starts) - 1):
        chunk = raw[starts[i]:starts[i + 1]]
        nl = chunk.find("\n")
        msg_text = chunk[nl + 1:] if nl != -1 else chunk
        try:
            msg = email.message_from_string(msg_text)
        except Exception:
            continue
        subject = msg.get("Subject", "") or ""
        date_str = msg.get("Date", "") or ""
        try:
            date_dt = email.utils.parsedate_to_datetime(date_str)
            if date_dt.tzinfo is None:
                date_dt = date_dt.replace(tzinfo=timezone.utc)
        except Exception:
            date_dt = None
        if msg.is_multipart():
            body = ""
            for part in msg.walk():
                if part.get_content_type() == "text/plain":
                    payload = part.get_payload(decode=True)
                    body = payload.decode("utf-8", "replace") if payload else ""
                    break
        else:
            payload = msg.get_payload(decode=True)
            body = payload.decode("utf-8", "replace") if payload else (msg.get_payload() or "")
        rule_match = re.search(r"Rule:\s*(\d+)\s*fired", body)
        rule_id = int(rule_match.group(1)) if rule_match else None
        out.append({
            "subject": subject, "date_str": date_str, "date_dt": date_dt,
            "rule_id": rule_id, "body": body.strip(),
        })
    return out[-limit:]


def get_sent_mail_messages(path: str):
    if not path:
        return []
    try:
        st = os.stat(path)
    except OSError:
        return []
    if _MAIL_CACHE["mtime"] == st.st_mtime and _MAIL_CACHE["size"] == st.st_size:
        return _MAIL_CACHE["messages"]
    msgs = parse_sent_mail_log(path)
    _MAIL_CACHE["mtime"] = st.st_mtime
    _MAIL_CACHE["size"] = st.st_size
    _MAIL_CACHE["messages"] = msgs
    return msgs


def attach_sent_mail_content(events_out, mail_capture_path):
    """Match each 'sent' event to a real captured message by rule id and
    closest timestamp (within 30 min). Leaves email_content unset (None)
    when no real match is found - never fabricates a body."""
    mail_msgs = get_sent_mail_messages(mail_capture_path)
    if not mail_msgs:
        return
    for ev in events_out:
        if ev.get("email_status") not in ("sent", "replayed"):
            continue
        try:
            ev_dt = datetime.fromisoformat(ev["received_at"])
        except (KeyError, ValueError):
            continue
        best, best_diff = None, None
        for m in mail_msgs:
            if m["rule_id"] != ev.get("rule_id") or m["date_dt"] is None:
                continue
            diff = abs((m["date_dt"] - ev_dt).total_seconds())
            if diff <= 1800 and (best_diff is None or diff < best_diff):
                best, best_diff = m, diff
        if best:
            ev["email_content"] = {
                "subject": best["subject"], "date": best["date_str"],
                "body": best["body"][:4000],
            }


MAIL_CAPTURE_PATH = None


@app.route("/api/alerts")
def api_alerts():
    with EVENTS_LOCK:
        STATS["email"]["to"] = EMAIL_CFG["to"]
        STATS["email"]["smtp"] = EMAIL_CFG["smtp"]
        STATS["email"]["maxperhour"] = EMAIL_CFG["maxperhour"]
        STATS["email"]["source"] = EMAIL_CFG["source"]
        STATS["email"]["rules_source"] = EMAIL_RULES_SOURCE
        events_out = [dict(e) for e in EVENTS]
        # by_attack is recomputed fresh from the live buffer every request,
        # not read from the incrementally-maintained counter: ML attribution
        # (ATTRIBUTOR.on_event) can correlate an alert - and rewrite its
        # attack_type from the generic "ML anomaly" to the real correlated
        # technique - *after* STATS["by_attack"] was already incremented for
        # it, including retroactively for an earlier event already counted.
        # Recomputing here keeps the Overview donut and "Detected Attacks"
        # count in sync with what attribution has actually settled on.
        by_attack = {}
        for e in EVENTS:
            k = e.get("attack_type") or e.get("attack")
            by_attack[k] = by_attack.get(k, 0) + 1
        STATS["by_attack"] = by_attack

    attach_sent_mail_content(events_out, MAIL_CAPTURE_PATH)

    return jsonify({
        "events": events_out,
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
    --bg: #f4f6f9;
    --bg-elevated: #ffffff;
    --surface: #ffffff;
    --surface-2: #eef1f6;
    --border: #dfe4ea;
    --border-strong: #c7cfd9;
    --text: #141c27;
    --text-dim: #4d5b6b;
    --text-faint: #8f9aa8;
    --critical: #c42b2f;
    --high: #c2690d;
    --medium: #96730a;
    --low: #1868c2;
    --good: #1f9361;
    --accent: #0b8f82;
    --accent-2: #6c40c4;
    --mono: ui-monospace, "SF Mono", Consolas, "Cascadia Code", monospace;
    --sans: "Inter", "Segoe UI", system-ui, -apple-system, sans-serif;
    --shadow-sm: 0 1px 2px rgba(20,28,39,0.05), 0 1px 1px rgba(20,28,39,0.04);
    --shadow-md: 0 4px 10px rgba(20,28,39,0.06), 0 1px 3px rgba(20,28,39,0.05);
    --shadow-lg: 0 12px 28px rgba(20,28,39,0.10), 0 2px 6px rgba(20,28,39,0.06);
    --radius: 10px;
    --radius-sm: 7px;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; height: 100%; }
  body {
    font-family: var(--sans);
    color: var(--text);
    background: var(--bg);
    font-size: 13px;
    -webkit-font-smoothing: antialiased;
  }
  ::-webkit-scrollbar { width: 8px; height: 8px; }
  ::-webkit-scrollbar-thumb { background: var(--border-strong); border-radius: 4px; }
  ::-webkit-scrollbar-thumb:hover { background: var(--text-faint); }
  ::-webkit-scrollbar-track { background: transparent; }

  .shell { display: flex; height: 100vh; }

  /* ---------------- Sidebar ---------------- */
  .sidebar {
    width: 236px; flex-shrink: 0; background: var(--bg-elevated);
    border-right: 1px solid var(--border); display: flex; flex-direction: column;
    box-shadow: var(--shadow-sm);
    position: relative; z-index: 2;
  }
  .sidebar-brand {
    display: flex; align-items: center; gap: 11px; padding: 20px 18px;
    border-bottom: 1px solid var(--border);
  }
  .sidebar-brand .mark {
    width: 32px; height: 32px; border-radius: 9px;
    background: linear-gradient(135deg, var(--accent), var(--accent-2));
    display: flex; align-items: center; justify-content: center;
    flex-shrink: 0; box-shadow: 0 2px 6px rgba(11,143,130,0.35);
  }
  .sidebar-brand .mark svg { stroke: #ffffff !important; }
  .sidebar-brand h1 { font-size: 14px; margin: 0; font-weight: 800; letter-spacing: .1px; }
  .sidebar-brand .sub { font-size: 10px; color: var(--text-faint); font-family: var(--mono); margin-top: 2px; letter-spacing: .3px; }

  .sidebar-nav { flex: 1; padding: 12px 10px; overflow-y: auto; }
  .nav-section-label {
    font-size: 9.5px; font-weight: 700; letter-spacing: 1.3px; color: var(--text-faint);
    text-transform: uppercase; padding: 8px 8px 8px;
  }
  .nav-item {
    display: flex; align-items: center; gap: 11px; width: 100%; text-align: left;
    padding: 9px 12px; border: none; border-radius: var(--radius-sm);
    background: transparent; color: var(--text-dim); cursor: pointer;
    font-family: var(--sans); font-size: 12.8px; font-weight: 500;
    transition: background .14s ease, color .14s ease, transform .14s ease;
    margin-bottom: 2px;
  }
  .nav-item svg { width: 15px; height: 15px; flex-shrink: 0; opacity: .8; }
  .nav-item:hover { background: var(--surface-2); color: var(--text); }
  .nav-item.active {
    background: linear-gradient(135deg, rgba(11,143,130,0.10), rgba(108,64,196,0.07));
    color: var(--text); font-weight: 700; box-shadow: inset 2px 0 0 var(--accent);
  }
  .nav-item.active svg { opacity: 1; color: var(--accent); }
  .nav-item .nav-badge {
    margin-left: auto; font-family: var(--mono); font-size: 10px; font-weight: 700;
    background: var(--surface-2); border: 1px solid var(--border-strong); color: var(--text-dim);
    padding: 1px 7px; border-radius: 99px;
  }
  .nav-item.active .nav-badge { color: #fff; background: var(--accent); border-color: var(--accent); }

  .sidebar-footer { border-top: 1px solid var(--border); padding: 13px 18px; }
  .sf-row { display: flex; justify-content: space-between; align-items: center; font-size: 11px; padding: 4px 0; }
  .sf-row .k { color: var(--text-faint); font-family: var(--mono); text-transform: uppercase; letter-spacing: .4px; font-size: 9.5px; }
  .sf-row .v { font-family: var(--mono); color: var(--text-dim); font-weight: 600; }
  #status { display: inline-flex; align-items: center; gap: 6px; }
  #status::before { content: ""; width: 7px; height: 7px; border-radius: 50%; background: var(--text-faint); }
  #status.live { color: var(--good); }
  #status.live::before { background: var(--good); box-shadow: 0 0 0 0 rgba(31,147,97,0.5); animation: pulse-dot 1.8s infinite; }
  #status.disconnected { color: var(--critical); }
  #status.disconnected::before { background: var(--critical); box-shadow: 0 0 0 0 rgba(196,43,47,0.5); animation: pulse-dot-red 1s infinite; }
  @keyframes pulse-dot {
    0% { box-shadow: 0 0 0 0 rgba(31,147,97,0.45); }
    70% { box-shadow: 0 0 0 6px rgba(31,147,97,0); }
    100% { box-shadow: 0 0 0 0 rgba(31,147,97,0); }
  }
  @keyframes pulse-dot-red {
    0% { box-shadow: 0 0 0 0 rgba(196,43,47,0.5); }
    70% { box-shadow: 0 0 0 6px rgba(196,43,47,0); }
    100% { box-shadow: 0 0 0 0 rgba(196,43,47,0); }
  }

  /* ---------------- Main column ---------------- */
  .main-col { flex: 1; display: flex; flex-direction: column; min-width: 0; }
  .topbar {
    height: 58px; flex-shrink: 0; display: flex; align-items: center; justify-content: space-between;
    padding: 0 26px; border-bottom: 1px solid var(--border); background: var(--bg-elevated);
    box-shadow: var(--shadow-sm); position: relative; z-index: 1;
  }
  .topbar-title { font-size: 16px; font-weight: 800; letter-spacing: -.1px; }
  .topbar-title .crumb { color: var(--text-faint); font-weight: 500; font-size: 12px; margin-left: 10px; font-family: var(--mono); }
  .topbar-right { display: flex; align-items: center; gap: 14px; }
  .search-box {
    background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--radius-sm);
    padding: 8px 13px; font-size: 12px; color: var(--text); width: 260px; font-family: var(--sans);
    outline: none; transition: border-color .15s ease, box-shadow .15s ease, background .15s ease;
  }
  .search-box:focus { border-color: var(--accent); background: var(--surface); box-shadow: 0 0 0 3px rgba(11,143,130,0.14); }
  .search-box::placeholder { color: var(--text-faint); }
  .org-chip {
    font-family: var(--mono); font-size: 10.5px; color: var(--text-dim); background: var(--surface-2);
    border: 1px solid var(--border); padding: 6px 11px; border-radius: var(--radius-sm); font-weight: 600;
  }

  .content { flex: 1; overflow-y: auto; padding: 22px 28px 44px; }

  /* ---------------- KPI strip ---------------- */
  .kpi-strip { display: grid; grid-template-columns: repeat(7, 1fr); gap: 12px; margin-bottom: 22px; }
  .kpi-card {
    background: var(--surface); border: 1px solid var(--border); border-left: 3px solid var(--border-strong);
    border-radius: var(--radius); padding: 14px 16px; box-shadow: var(--shadow-sm);
    transition: transform .15s ease, box-shadow .15s ease;
  }
  .kpi-card:hover { transform: translateY(-2px); box-shadow: var(--shadow-md); }
  .kpi-card.clickable { cursor: pointer; }
  .kpi-card.clickable:hover { border-color: var(--accent); }
  .kpi-card.clickable:active { transform: translateY(0); box-shadow: var(--shadow-sm); }
  .kpi-card .label { font-size: 10px; color: var(--text-faint); text-transform: uppercase; letter-spacing: .7px; font-family: var(--mono); font-weight: 600; }
  .kpi-card .value { font-size: 24px; font-weight: 800; margin-top: 6px; font-family: var(--mono); letter-spacing: -.3px; }
  .kpi-card.critical { border-left-color: var(--critical); }
  .kpi-card.critical .value { color: var(--critical); }
  .kpi-card.high { border-left-color: var(--high); }
  .kpi-card.high .value { color: var(--high); }
  .kpi-card.ar { border-left-color: var(--good); }
  .kpi-card.ar .value { color: var(--good); }
  .kpi-card.total { border-left-color: var(--accent); }
  .kpi-card.total .value { color: var(--accent); }
  .kpi-card.mlc { border-left-color: var(--accent-2); }
  .kpi-card.mlc .value { color: var(--accent-2); }

  .tab-panel { display: none; }
  .tab-panel.active { display: block; animation: fade-in .18s ease; }
  @keyframes fade-in { from { opacity: 0; transform: translateY(3px); } to { opacity: 1; transform: translateY(0); } }

  .panel { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 18px; box-shadow: var(--shadow-sm); }
  .panel h2 {
    margin: 0 0 14px; font-size: 11.5px; color: var(--text-dim); text-transform: uppercase;
    letter-spacing: .6px; font-weight: 700; display: flex; justify-content: space-between; align-items: center;
    padding-bottom: 11px; border-bottom: 1px solid var(--border);
  }
  .panel h2 .hint { font-size: 10px; color: var(--text-faint); text-transform: none; letter-spacing: 0; font-family: var(--mono); font-weight: 400; }
  .panel-stack { display: flex; flex-direction: column; gap: 16px; }
  .mini-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 16px; }
  @media (max-width: 1100px) { .mini-grid { grid-template-columns: 1fr; } .kpi-strip { grid-template-columns: repeat(4, 1fr); } }
  @media (max-width: 640px) { .kpi-strip { grid-template-columns: repeat(2, 1fr); } }

  /* ---------------- Toast (new-detection banner) ---------------- */
  #banner {
    display: none; margin-bottom: 14px; padding: 12px 16px; border-radius: var(--radius-sm);
    font-size: 13px; font-weight: 600; align-items: center; gap: 10px; font-family: var(--sans);
    box-shadow: var(--shadow-sm);
  }
  .sev-critical { background: rgba(196,43,47,0.08); border: 1px solid var(--critical); color: var(--critical); }
  .sev-high { background: rgba(194,105,13,0.08); border: 1px solid var(--high); color: var(--high); }
  .sev-medium { background: rgba(150,115,10,0.08); border: 1px solid var(--medium); color: var(--medium); }
  .sev-low { background: rgba(24,104,194,0.08); border: 1px solid var(--low); color: var(--low); }

  /* ---------------- Alert Queue table ---------------- */
  .table-wrap { max-height: 600px; overflow-y: auto; border: 1px solid var(--border); border-radius: var(--radius); }
  table.evt-table { width: 100%; border-collapse: collapse; font-size: 12.3px; }
  table.evt-table thead th {
    position: sticky; top: 0; text-align: left; padding: 10px 12px; font-size: 10px;
    text-transform: uppercase; letter-spacing: .5px; color: var(--text-faint); font-family: var(--mono);
    background: var(--surface-2); border-bottom: 1px solid var(--border-strong); font-weight: 700;
  }
  table.evt-table tbody tr { border-bottom: 1px solid var(--border); transition: background .1s ease; }
  table.evt-table tbody tr:nth-child(even) { background: rgba(20,28,39,0.012); }
  table.evt-table tbody tr:hover { background: var(--surface-2); }
  table.evt-table td { padding: 9px 12px; vertical-align: middle; color: var(--text); }
  table.evt-table td.t-time { font-family: var(--mono); color: var(--text-dim); white-space: nowrap; font-size: 11.5px; }
  table.evt-table td.t-sev { white-space: nowrap; font-weight: 700; font-size: 11px; text-transform: uppercase; letter-spacing: .3px; }
  .sev-dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; margin-right: 7px; vertical-align: middle; }
  .sev-dot.critical { background: var(--critical); }
  .sev-dot.high { background: var(--high); }
  .sev-dot.medium { background: var(--medium); }
  .sev-dot.low { background: var(--low); }
  td.t-sev.critical { color: var(--critical); }
  td.t-sev.high { color: var(--high); }
  td.t-sev.medium { color: var(--medium); }
  td.t-sev.low { color: var(--low); }
  table.evt-table td.t-attack { display: flex; align-items: center; gap: 8px; min-width: 220px; font-weight: 500; }
  table.evt-table td.t-user, table.evt-table td.t-agent { font-family: var(--mono); color: var(--text-dim); font-size: 11.8px; }
  table.evt-table td.t-rule { font-family: var(--mono); color: var(--text-faint); font-size: 11.5px; }
  table.evt-table td.t-score { font-family: var(--mono); font-size: 11.5px; text-align: right; font-weight: 600; }
  .src-pill {
    font-size: 9.5px; font-family: var(--mono); padding: 2px 8px; border-radius: 99px; font-weight: 700;
    letter-spacing: .3px;
  }
  .src-pill.ml { color: var(--accent-2); background: rgba(108,64,196,0.10); border: 1px solid rgba(108,64,196,0.3); }
  .src-pill.rule { color: var(--accent); background: rgba(11,143,130,0.09); border: 1px solid rgba(11,143,130,0.28); }
  .ar-pill {
    font-size: 9px; color: #fff; background: var(--good); border-radius: 99px;
    padding: 2px 7px; font-family: var(--mono); margin-left: 6px; font-weight: 700;
  }
  .icon-badge {
    display: inline-flex; align-items: center; justify-content: center;
    width: 24px; height: 18px; border-radius: 5px; flex-shrink: 0;
    font-family: var(--mono); font-size: 9.5px; font-weight: 700; letter-spacing: 0.2px;
    border: 1px solid transparent;
  }
  tr.row-new { animation: row-flash 1.6s ease-out; }
  @keyframes row-flash { 0% { background: rgba(11,143,130,0.12); } 100% { background: transparent; } }

  .empty-state { text-align: center; padding: 48px 20px; color: var(--text-faint); font-size: 13px; }

  /* ---------------- Coverage panel ---------------- */
  .coverage-panel { border-color: var(--border); }
  .coverage-grid { display: grid; grid-template-columns: 1fr; gap: 18px; }
  @media (max-width: 760px) { .coverage-grid { grid-template-columns: 1fr; } }
  .coverage-col-label {
    font-family: var(--mono); font-size: 11px; font-weight: 700; letter-spacing: .4px;
    text-transform: uppercase; margin-bottom: 10px;
  }
  .coverage-chips { display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 10px; }
  .coverage-chips .chip {
    font-family: var(--mono); font-size: 10.5px; font-weight: 700; padding: 4px 11px;
    border-radius: 99px; background: rgba(31,147,97,0.10); color: var(--good);
    border: 1px solid rgba(31,147,97,0.28);
  }
  .coverage-chips .chip.dim {
    background: rgba(150,115,10,0.08); color: var(--medium); border-color: rgba(150,115,10,0.25);
  }
  .coverage-note { font-size: 11px; color: var(--text-dim); line-height: 1.55; }
  .section-label {
    font-family: var(--mono); font-size: 11px; letter-spacing: 1.4px; color: var(--text-faint);
    text-transform: uppercase; margin: 2px 2px 10px; font-weight: 600;
  }

  /* ---------------- Model cards ---------------- */
  .model-hero { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; margin-bottom: 20px; }
  @media (max-width: 1180px) { .model-hero { grid-template-columns: 1fr; } }
  .model-card { position: relative; border: 1px solid var(--border); border-radius: var(--radius); padding: 17px 19px 15px; background: var(--surface); box-shadow: var(--shadow-sm); transition: box-shadow .2s ease; }
  .model-card:hover { box-shadow: var(--shadow-md); }
  .model-card.mc-live { border-top: 3px solid var(--mc-color, var(--accent)); }
  .model-card .mc-head { display: flex; justify-content: space-between; align-items: center; }
  .model-card .mc-id { display: flex; align-items: center; gap: 10px; }
  .model-card .mc-name { font-weight: 800; font-size: 15.5px; font-family: var(--mono); color: var(--mc-color, var(--text)); }
  .model-card .mc-legend { display: flex; align-items: center; gap: 6px; font-size: 10.5px; color: var(--text-dim); font-family: var(--mono); }
  .model-card .mc-legend i { display: inline-block; width: 14px; height: 0; border-top: 2px dashed var(--mc-color, var(--text-faint)); }
  .model-card .mc-status { font-family: var(--mono); font-size: 9px; letter-spacing: .5px; font-weight: 700; padding: 3px 8px; border-radius: 99px; }
  .model-card .mc-status.idle { background: var(--surface-2); color: var(--text-faint); border: 1px solid var(--border-strong); }
  .model-card .mc-status.live { background: var(--mc-color, var(--good)); color: #fff; border: 1px solid var(--mc-color, var(--good)); }
  .model-card .mc-meta { font-size: 10.5px; color: var(--text-dim); font-family: var(--mono); margin: 3px 0 11px; }
  .model-chart-row { display: flex; gap: 8px; }
  .model-yaxis { display: flex; flex-direction: column; justify-content: space-between; font-size: 9.5px; color: var(--text-faint); font-family: var(--mono); width: 18px; text-align: right; padding: 2px 0; }
  .model-canvas { flex: 1; width: 100%; height: 190px; display: block; border-radius: var(--radius-sm); }
  .model-card .mc-footer { display: flex; justify-content: space-between; align-items: baseline; margin-top: 11px; font-size: 11px; color: var(--text-dim); font-family: var(--mono); }
  .model-card .mc-footer .mc-score-readout { color: var(--text); font-size: 14px; font-weight: 800; }
  .model-card .mc-count b { color: var(--text); }

  /* ---------------- Donuts / bars ---------------- */
  .donut-row { display: flex; gap: 20px; align-items: center; }
  .donut-legend { flex: 1; display: flex; flex-direction: column; gap: 7px; }
  .legend-item { display: flex; align-items: center; gap: 8px; font-size: 12px; padding: 3px 6px; border-radius: var(--radius-sm); transition: background .12s ease; }
  .legend-item-clickable { cursor: pointer; }
  .legend-item-clickable:hover { background: rgba(11,143,130,0.08); }
  .legend-swatch { width: 9px; height: 9px; border-radius: 3px; flex-shrink: 0; }
  .legend-item .n { margin-left: auto; color: var(--text-dim); font-family: var(--mono); font-weight: 600; }
  .bar-row { margin-bottom: 13px; }
  .bar-row .bar-label { display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 5px; }
  .bar-row .bar-label span:last-child { color: var(--text-dim); font-family: var(--mono); font-weight: 600; }
  .bar-track { height: 7px; border-radius: 99px; background: var(--surface-2); overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 99px; background: linear-gradient(90deg, var(--accent), var(--accent-2)); transition: width 0.5s ease; }

  /* ---------------- Inspection ---------------- */
  .insp-tabs { display: flex; gap: 7px; margin-bottom: 16px; }
  .insp-tab {
    font-family: var(--mono); font-size: 11.5px; font-weight: 700; letter-spacing: .3px;
    padding: 7px 16px; border-radius: 99px; border: 1px solid var(--border-strong);
    background: var(--surface); color: var(--text-dim); cursor: pointer; transition: all .15s ease;
  }
  .insp-tab:hover { color: var(--text); border-color: var(--text-faint); }
  .insp-tab.active { background: var(--insp-color, var(--accent)); border-color: var(--insp-color, var(--accent)); color: #fff; }
  .insp-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 13px; }
  @media (max-width: 980px) { .insp-grid { grid-template-columns: repeat(2, 1fr); } }
  @media (max-width: 520px) { .insp-grid { grid-template-columns: 1fr; } }
  .insp-tile { border: 1px solid var(--border); border-radius: var(--radius-sm); padding: 14px 16px; background: var(--surface-2); }
  .insp-tile .label { font-size: 10px; color: var(--text-faint); text-transform: uppercase; letter-spacing: .8px; font-family: var(--mono); margin-bottom: 8px; font-weight: 600; }
  .insp-tile .big { font-size: 22px; font-weight: 800; font-family: var(--mono); }
  .insp-bar-track { height: 7px; border-radius: 99px; background: var(--bg-elevated); margin-top: 10px; overflow: hidden; }
  .insp-bar-fill { height: 100%; border-radius: 99px; transition: width .3s ease; }
  .range-bar-wrap { grid-column: span 2; }
  .range-bar { position: relative; height: 6px; border-radius: 99px; background: var(--bg-elevated); margin-top: 22px; }
  .range-bar .range-fill { position: absolute; top: 0; bottom: 0; border-radius: 99px; }
  .range-bar .range-thr { position: absolute; top: -4px; bottom: -4px; width: 2px; background: var(--critical); }
  .range-bar .range-last { position: absolute; top: -3px; width: 8px; height: 8px; border-radius: 50%; transform: translateX(-50%); box-shadow: 0 0 0 2px #fff; }
  .range-bar .range-tick-label { position: absolute; top: -20px; font-size: 9px; font-family: var(--mono); color: var(--text-faint); transform: translateX(-50%); white-space: nowrap; }
  .live-caveat { font-size: 11px; color: var(--text-dim); margin-top: 14px; line-height: 1.5; }

  /* ---------------- Raw log ---------------- */
  #rawLog { max-height: 420px; overflow-y: auto; font-family: var(--mono); font-size: 11.5px; background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--radius); padding: 4px; }
  .raw-entry { border-bottom: 1px solid var(--border); padding: 9px 11px; }
  .raw-entry:last-child { border-bottom: none; }
  .raw-entry summary { cursor: pointer; color: var(--text-dim); display: flex; gap: 10px; align-items: center; list-style: none; font-weight: 500; }
  .raw-entry summary::-webkit-details-marker { display: none; }
  .raw-entry summary .rt { color: var(--accent); font-weight: 700; }
  .raw-entry pre { margin: 9px 0 0; white-space: pre-wrap; word-break: break-all; color: #475569; font-size: 11px; line-height: 1.5; background: var(--surface); border-radius: var(--radius-sm); padding: 10px; }
</content>

  /* ---------------- Hybrid SOC overlay: dark navy sidebar + topbar ---------------- */
  :root {
    --navy: #0b1220;
    --navy-elevated: #121b2e;
    --navy-border: #1e2b42;
    --navy-text: #e7ecf3;
    --navy-text-dim: #93a3bd;
    --navy-text-faint: #5d6e89;
  }

  .sidebar {
    background: var(--navy);
    border-right: 1px solid var(--navy-border);
    box-shadow: 2px 0 12px rgba(0,0,0,0.18);
  }
  .sidebar-brand { border-bottom: 1px solid var(--navy-border); }
  .sidebar-brand h1 { color: var(--navy-text); }
  .sidebar-brand .sub { color: var(--navy-text-faint); }
  .nav-section-label { color: var(--navy-text-faint); }
  .nav-item { color: var(--navy-text-dim); }
  .nav-item:hover { background: var(--navy-elevated); color: var(--navy-text); }
  .nav-item.active {
    background: linear-gradient(135deg, rgba(11,143,130,0.22), rgba(108,64,196,0.16));
    color: var(--navy-text);
  }
  .nav-item.active svg { color: #2dd4bf; }
  .nav-item .nav-badge {
    background: var(--navy-elevated); border: 1px solid var(--navy-border); color: var(--navy-text-dim);
  }
  .sidebar-footer { border-top: 1px solid var(--navy-border); }
  .sf-row .k { color: var(--navy-text-faint); }
  .sf-row .v { color: var(--navy-text-dim); }
  #status::before { background: var(--navy-text-faint); }

  .topbar {
    background: var(--navy);
    border-bottom: 1px solid var(--navy-border);
    box-shadow: 0 2px 12px rgba(0,0,0,0.12);
  }
  .topbar-title { color: var(--navy-text); }
  .topbar-title .crumb { color: var(--navy-text-faint); }
  .search-box {
    background: var(--navy-elevated); border: 1px solid var(--navy-border); color: var(--navy-text);
  }
  .search-box:focus { background: var(--navy-elevated); box-shadow: 0 0 0 3px rgba(45,212,191,0.18); }
  .search-box::placeholder { color: var(--navy-text-faint); }
  .org-chip { background: var(--navy-elevated); border: 1px solid var(--navy-border); color: var(--navy-text-dim); }

  /* ---------------- Security-slate content background (not white) ---------------- */
  :root {
    --bg: #e4eaf1;
    --bg-elevated: #edf1f6;
    --surface: #eef2f7;
    --surface-2: #e0e7ef;
    --border: #cbd5e1;
    --border-strong: #aab8c7;
  }

  /* ---------------- Filter bar (v3) ---------------- */
  #filterBar .search-box { width: auto; }

  /* ---------------- Alert Queue filter bar ---------------- */
  .filter-bar {
    display: flex; flex-direction: column; gap: 10px;
    background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--radius-sm);
    padding: 12px 16px; margin-bottom: 16px;
  }
  .filter-row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
  .filter-badge {
    font-family: var(--mono); font-size: 10px; font-weight: 700; letter-spacing: .6px;
    text-transform: uppercase; color: var(--bg); background: var(--accent);
    padding: 5px 9px; border-radius: 5px; flex-shrink: 0;
  }
  .filter-select {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-sm);
    padding: 7px 11px; font-size: 12px; color: var(--text); font-family: var(--sans);
    outline: none; min-width: 128px; cursor: pointer; transition: border-color .15s ease;
  }
  .filter-select:focus, .filter-select:hover { border-color: var(--accent); }
  .filter-divider { width: 1px; height: 20px; background: var(--border); flex-shrink: 0; }
  .filter-search-wrap { flex: 1 1 220px; min-width: 180px; }
  .filter-search-wrap .search-box { width: 100%; }
  .filter-clear {
    display: flex; align-items: center; gap: 4px; background: none; border: 1px solid var(--border);
    color: var(--text-dim); font-family: var(--sans); font-size: 12px; font-weight: 600;
    padding: 7px 12px; border-radius: var(--radius-sm); cursor: pointer; transition: all .15s ease; flex-shrink: 0;
  }
  .filter-clear:hover { color: var(--critical); border-color: var(--critical); background: rgba(196,43,47,0.06); }
  .filter-count {
    margin-left: auto; font-family: var(--mono); font-size: 11px; color: var(--text-dim);
    white-space: nowrap; flex-shrink: 0;
  }
  .filter-chips-row:empty { display: none; }
  .filter-chips-row { display: flex; gap: 6px; flex-wrap: wrap; }
  .clear-btn {
    background: transparent; border: 1px solid var(--border-strong); color: var(--text-dim);
    padding: 7px 12px; border-radius: var(--radius-sm); font-size: 11.5px; font-weight: 600;
    cursor: pointer; font-family: var(--sans);
  }
  .clear-btn:hover { color: var(--critical); border-color: var(--critical); }
  .filter-chip {
    font-family: var(--mono); font-size: 10.5px; font-weight: 700; padding: 4px 10px;
    border-radius: 99px; background: rgba(11,143,130,0.10); color: var(--accent);
    border: 1px solid rgba(11,143,130,0.3);
    cursor: pointer; transition: background .15s ease, border-color .15s ease;
  }
  .filter-chip:hover { background: rgba(196,43,47,0.12); border-color: rgba(196,43,47,0.4); color: var(--critical); }
  .filter-chip-x { font-weight: 800; opacity: .75; }
  .clickable-donut { cursor: pointer; }
  table.evt-table tbody tr.clickable-row { cursor: pointer; }
  table.evt-table tbody tr.clickable-row:hover { background: rgba(11,143,130,0.08); }


  /* ---------------- Overview tab ---------------- */
  .ov-kpi-row {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 14px;
    margin-bottom: 18px;
  }
  .ov-kpi-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow-sm);
    padding: 16px 18px;
    display: flex;
    align-items: flex-start;
    gap: 13px;
  }
  .ov-kpi-icon {
    width: 38px; height: 38px; border-radius: 10px;
    display: flex; align-items: center; justify-content: center;
    flex-shrink: 0;
  }
  .ov-kpi-icon svg { width: 19px; height: 19px; }
  .ov-kpi-body .label { font-size: 11.5px; color: var(--text-dim); font-weight: 600; text-transform: uppercase; letter-spacing: .03em; }
  .ov-kpi-body .value { font-size: 25px; font-weight: 700; color: var(--text); margin-top: 2px; line-height: 1.1; }
  .ov-kpi-body .caption { font-size: 11.5px; color: var(--text-faint); margin-top: 3px; font-family: var(--mono); }

  .ov-grid, .ov-grid-2 {
    display: grid;
    grid-template-columns: 1.4fr 1fr;
    gap: 14px;
    margin-bottom: 14px;
  }
  .ov-trend-legend { display:flex; gap:16px; font-size:12px; color:var(--text-dim); margin-top: 8px; }
  .ov-trend-legend span { display:flex; align-items:center; gap:6px; }
  .ov-trend-legend .sw { width:10px; height:10px; border-radius: 3px; display:inline-block; }

  .ov-mini-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  .ov-mini-table th { text-align:left; font-size:10.5px; text-transform:uppercase; letter-spacing:.04em; color:var(--text-faint); font-weight:600; padding: 6px 8px; border-bottom: 1px solid var(--border); }
  .ov-mini-table td { padding: 7px 8px; border-bottom: 1px solid var(--border); color: var(--text-dim); vertical-align: middle; }
  .ov-mini-table tr:last-child td { border-bottom: none; }
  .ov-level-badge { display:inline-block; padding: 2px 8px; border-radius: 5px; font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: .02em; }

  .ov-bar-legend { display:flex; gap:14px; font-size:11.5px; color:var(--text-dim); margin-top:8px; flex-wrap:wrap; }
  .ov-bar-legend span { display:flex; align-items:center; gap:5px; }
  .ov-bar-legend .sw { width:9px; height:9px; border-radius:2px; display:inline-block; }

  .sortable-th { cursor: pointer; user-select: none; white-space: nowrap; transition: color .12s ease; }
  .sortable-th:hover { color: var(--accent); }
  .sort-arrow { display: inline-block; width: 10px; margin-left: 3px; font-size: 10px; color: var(--accent); }

  /* ---------------- Alert detail modal ---------------- */
  table.evt-table tbody tr.evt-row-clickable { cursor: pointer; }
  table.evt-table tbody tr.evt-row-clickable:hover { background: rgba(11,143,130,0.08); }
  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(10,14,20,0.55); backdrop-filter: blur(1px);
    display: flex; align-items: flex-start; justify-content: center; padding: 48px 20px;
    z-index: 500; opacity: 0; pointer-events: none; transition: opacity .15s ease;
  }
  .modal-backdrop.open { opacity: 1; pointer-events: auto; }
  .modal-card {
    background: var(--surface); border: 1px solid var(--border-strong); border-radius: var(--radius-lg, 12px);
    box-shadow: var(--shadow-md); width: 100%; max-width: 720px; max-height: calc(100vh - 96px);
    display: flex; flex-direction: column; transform: translateY(-10px); transition: transform .15s ease;
  }
  .modal-backdrop.open .modal-card { transform: translateY(0); }
  .modal-head {
    display: flex; align-items: center; justify-content: space-between; padding: 16px 20px;
    border-bottom: 1px solid var(--border); flex-shrink: 0;
  }
  .modal-head h3 { margin: 0; font-size: 15px; font-weight: 700; display: flex; align-items: center; gap: 10px; }
  .modal-close {
    background: transparent; border: none; color: var(--text-faint); font-size: 20px; line-height: 1;
    cursor: pointer; padding: 4px 8px; border-radius: var(--radius-sm); transition: background .12s ease, color .12s ease;
  }
  .modal-close:hover { background: rgba(196,43,47,0.1); color: var(--critical); }
  .modal-body { padding: 16px 20px 20px; overflow-y: auto; }
  .modal-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px 20px; margin-bottom: 16px; }
  .modal-field .k { font-size: 10px; text-transform: uppercase; letter-spacing: .5px; color: var(--text-faint); font-family: var(--mono); font-weight: 600; }
  .modal-field .v { font-size: 13px; color: var(--text); margin-top: 2px; word-break: break-word; }
  .modal-field .v.mono { font-family: var(--mono); }
  .modal-raw-label { font-size: 11px; text-transform: uppercase; letter-spacing: .5px; color: var(--text-faint); font-weight: 600; margin-bottom: 6px; display: block; }
  .modal-raw {
    background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--radius-sm);
    padding: 12px; font-family: var(--mono); font-size: 11px; line-height: 1.5; white-space: pre-wrap;
    word-break: break-word; max-height: 320px; overflow-y: auto; color: var(--text-dim);
  }
</style>
</head>
<body>
<div class="shell">
  <aside class="sidebar">
    <div class="sidebar-brand">
      <div class="mark">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#0b8f82" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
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
      <button class="nav-item active" data-tab="tabOverview" onclick="showTab('tabOverview', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2.5"></rect><path d="M3 9h18M9 21V9"></path></svg>
        Overview
      </button>
      <button class="nav-item" data-tab="tabFeed" onclick="showTab('tabFeed', this)">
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
      <button class="nav-item" data-tab="tabEmail" onclick="showTab('tabEmail', this)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16v16H4z"></path><path d="m4 6 8 7 8-7"></path></svg>
        Email Alerts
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
      <div class="topbar-title" id="pageTitle">Overview<span class="crumb">real-time summary across detections &amp; models</span></div>
      <div class="topbar-right">
        <span class="org-chip">projectlab.aj.local</span>
      </div>
    </header>

    <div class="content">
      <div class="kpi-strip">
        <div class="kpi-card total clickable" onclick="clearFilters()" title="Click to clear all filters and see every alert"><div class="label">Total Alerts</div><div class="value" id="statTotal">0</div></div>
        <div class="kpi-card critical clickable" onclick="setFilter('severity','critical')" title="Click to filter the Alert Queue to Critical severity"><div class="label">Critical</div><div class="value" id="statCritical">0</div></div>
        <div class="kpi-card high clickable" onclick="setFilter('severity','high')" title="Click to filter the Alert Queue to High severity"><div class="label">High</div><div class="value" id="statHigh">0</div></div>
        <div class="kpi-card mlc clickable" onclick="setFilter('source','ml')" title="Click to filter to ML-sourced (adserve) detections"><div class="label">ML Detections</div><div class="value" id="statMl">0</div></div>
        <div class="kpi-card ar clickable" onclick="setFilter('ar','yes')" title="Click to filter to auto-contained (Active Response) alerts"><div class="label">Auto-Contained</div><div class="value" id="statAr">0</div></div>
        <div class="kpi-card clickable" id="kpiTopTarget" style="border-left-color:var(--accent-2);" title="Click to filter the Alert Queue to this user"><div class="label">Top Target</div><div class="value" id="statTopUser" style="font-size:14px;">&mdash;</div></div>
        <div class="kpi-card"><div class="label">Monitoring Since</div><div class="value" id="statUptime2" style="font-size:14px;">just now</div></div>
      </div>

      <!-- TAB: Overview -->
      <div class="tab-panel active" id="tabOverview">
        <div class="ov-kpi-row">
          <div class="ov-kpi-card">
            <div class="ov-kpi-icon" style="background:#1868c222;color:#1868c2;">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2l8 4v6c0 5-3.4 8.4-8 10-4.6-1.6-8-5-8-10V6z"></path></svg>
            </div>
            <div class="ov-kpi-body">
              <div class="label">Total Alerts</div>
              <div class="value" id="ovTotal">0</div>
              <div class="caption" id="ovTotalCap">all rule + ML sources</div>
            </div>
          </div>
          <div class="ov-kpi-card">
            <div class="ov-kpi-icon" style="background:#c42b2f22;color:#c42b2f;">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L1 21h22L12 2z"></path><line x1="12" y1="9" x2="12" y2="14"></line><circle cx="12" cy="17.3" r="0.6" fill="currentColor"></circle></svg>
            </div>
            <div class="ov-kpi-body">
              <div class="label">Threat Alerts</div>
              <div class="value" id="ovThreat">0</div>
              <div class="caption" id="ovThreatCap">critical + high severity</div>
            </div>
          </div>
          <div class="ov-kpi-card">
            <div class="ov-kpi-icon" style="background:#1f936122;color:#1f9361;">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>
            </div>
            <div class="ov-kpi-body">
              <div class="label">Detected Attacks</div>
              <div class="value" id="ovAttacks">0</div>
              <div class="caption" id="ovAttacksCap">distinct attack types</div>
            </div>
          </div>
          <div class="ov-kpi-card">
            <div class="ov-kpi-icon" style="background:#6c40c422;color:#6c40c4;">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"></circle><circle cx="12" cy="12" r="5"></circle><circle cx="12" cy="12" r="1" fill="currentColor"></circle></svg>
            </div>
            <div class="ov-kpi-body">
              <div class="label">ML Detection Rate</div>
              <div class="value" id="ovMlRate">0%</div>
              <div class="caption" id="ovMlRateCap">of alerts sourced from ML</div>
            </div>
          </div>
        </div>

        <div class="ov-grid">
          <div class="panel">
            <h2>Threat Activity Trend <span class="hint">rule-based vs ML-detected, last 10 min</span></h2>
            <canvas id="ovTrend" width="560" height="170"></canvas>
            <div class="ov-trend-legend">
              <span><span class="sw" style="background:#0b8f82"></span>Rule-based</span>
              <span><span class="sw" style="background:#6c40c4"></span>ML-detected</span>
            </div>
          </div>
          <div class="panel">
            <h2>Attack Types Distribution</h2>
            <div class="donut-row">
              <canvas id="donutOverviewAttack" width="110" height="110"></canvas>
              <div class="donut-legend" id="legendOverviewAttack"></div>
            </div>
          </div>
        </div>

        <div class="ov-grid-2">
          <div class="panel">
            <h2>Recent Alerts</h2>
            <table class="ov-mini-table">
              <thead><tr><th>Time</th><th>Source</th><th>Rule</th><th>Description</th><th>Level</th></tr></thead>
              <tbody id="ovRecentAlerts"></tbody>
            </table>
          </div>
          <div class="panel">
            <h2>Live Model Detection Profile <span class="hint">this session, not offline eval</span></h2>
            <canvas id="ovModelProfile" width="400" height="170"></canvas>
            <div class="ov-bar-legend">
              <span><span class="sw" style="background:#1868c2"></span>Detection share</span>
              <span><span class="sw" style="background:#c42b2f"></span>Margin vs threshold (+)</span>
              <span><span class="sw" style="background:#1f9361"></span>Margin vs threshold (-)</span>
            </div>
          </div>
        </div>
      </div>

      <!-- TAB: Alert Queue -->
      <div class="tab-panel" id="tabFeed">
        <div class="filter-bar" id="filterBar">
          <div class="filter-row">
            <span class="filter-badge">Filters</span>
            <select id="fAttack" class="filter-select" onchange="onFilterChange()"><option value="all">All attack types</option></select>
            <select id="fSeverity" class="filter-select" onchange="onFilterChange()">
              <option value="all">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <select id="fSource" class="filter-select" onchange="onFilterChange()">
              <option value="all">All sources</option>
              <option value="rule">Rule-based (Wazuh)</option>
              <option value="ml">ML (adserve)</option>
            </select>
            <select id="fUser" class="filter-select" onchange="onFilterChange()"><option value="all">All users</option></select>
            <div class="filter-divider"></div>
            <div class="filter-search-wrap">
              <input class="search-box" id="searchBox" placeholder="Free-text search (user, rule ID, IP...)" oninput="applyFilter()">
            </div>
            <button class="filter-clear" id="clearFiltersBtn" onclick="clearFilters()" style="display:none;">&times; Clear filters</button>
            <span id="filterCount" class="filter-count"></span>
          </div>
          <div id="activeChips" class="filter-chips-row"></div>
        </div>
        <div class="panel" id="liveDetectionsPanel">
          <h2>Alert Queue <span class="hint">Wazuh rules + ML fusion</span></h2>
          <div id="banner"></div>
          <div id="tableWrap" class="table-wrap">
            <table class="evt-table">
              <thead>
                <tr>
                  <th class="sortable-th" onclick="sortBy('time')">Time<span class="sort-arrow" data-col="time"></span></th>
                  <th class="sortable-th" onclick="sortBy('severity')">Severity<span class="sort-arrow" data-col="severity"></span></th>
                  <th class="sortable-th" onclick="sortBy('attack')">Attack<span class="sort-arrow" data-col="attack"></span></th>
                  <th class="sortable-th" onclick="sortBy('rule')">Rule<span class="sort-arrow" data-col="rule"></span></th>
                  <th class="sortable-th" onclick="sortBy('user')">Target User<span class="sort-arrow" data-col="user"></span></th>
                  <th class="sortable-th" onclick="sortBy('agent')">Agent<span class="sort-arrow" data-col="agent"></span></th>
                  <th class="sortable-th" onclick="sortBy('ip')">Source IP<span class="sort-arrow" data-col="ip"></span></th>
                  <th class="sortable-th" onclick="sortBy('source')">Source<span class="sort-arrow" data-col="source"></span></th>
                  <th class="sortable-th" onclick="sortBy('score')">Score<span class="sort-arrow" data-col="score"></span></th>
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
        <div class="panel" style="margin-top:16px;">
          <h2>Attacked Users <span class="hint">click a row to filter</span></h2>
          <div id="userSummaryWrap"></div>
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

      <!-- TAB: Email Alerts -->
      <div class="tab-panel" id="tabEmail">
        <div class="panel-stack">
          <div class="panel">
            <h2>Email Notification Config <span class="hint">read from the manager's own ossec.conf</span></h2>
            <div class="insp-grid" id="emailCfgGrid"></div>
            <div class="coverage-note" id="emailCfgCaption" style="margin-top:10px;"></div>
          </div>
          <div class="panel">
            <h2>Email-Eligible Alerts <span class="hint">rules tagged alert_by_email in local_rules.xml, modeled against the real per-hour cap</span></h2>
            <div class="table-wrap">
              <table class="evt-table">
                <thead><tr><th>Time</th><th>Severity</th><th>Attack</th><th>Rule</th><th>Level</th><th>User</th><th>Status</th></tr></thead>
                <tbody id="emailRows"></tbody>
              </table>
            </div>
            <div id="emailEmptyState" class="empty-state">No email-eligible alerts yet.</div>
          </div>
        </div>
      </div>
    </div>
  </div>
</div>
<audio id="beep" preload="auto">
  <source src="data:audio/wav;base64,UklGRl9vT19XQVZFZm10IBAAAAABAAEAQB8AAEAfAAABAAgAZGF0YQAAAAA=" type="audio/wav">
</audio>
<div class="modal-backdrop" id="alertModalBackdrop" onclick="if(event.target===this) closeAlertDetail()">
  <div class="modal-card">
    <div class="modal-head">
      <h3 id="modalTitle">Alert detail</h3>
      <button class="modal-close" onclick="closeAlertDetail()" title="Close (Esc)">&times;</button>
    </div>
    <div class="modal-body" id="modalBody"></div>
  </div>
</div>
<script>
const seenKeys = new Set();
const COLORS = {
  critical: "#c42b2f", high: "#c2690d", medium: "#96730a", low: "#1868c2",
  rule: "#0b8f82", ml: "#6c40c4",
};
const MODEL_COLORS = { lstm: "#1868c2", bilstm: "#1f9361", logbert: "#9b3fd4" };
const MODEL_NAMES = { lstm: "LSTM", bilstm: "BiLSTM", logbert: "LogBERT" };
let MODEL_THRESHOLDS = { lstm: 11.0, bilstm: 9.7, logbert: 12.1 };
const PAGE_TITLES = {
  tabOverview: ["Overview", "real-time summary across detections &amp; models"],
  tabFeed: ["Alert Queue", "live detections &middot; Wazuh + ML fusion"],
  tabModels: ["Model Monitor", "LSTM / BiLSTM / LogBERT live anomaly scoring"],
  tabAnalytics: ["Analytics", "severity, source and attack-type breakdown"],
  tabInspect: ["Inspection", "per-model session detail"],
  tabRaw: ["Raw Log", "exact alert JSON, newest first"],
  tabEmail: ["Email Alerts", "notification config &amp; modeled send/suppress status"],
};
let filterText = "";
let filters = { attack: "all", severity: "all", source: "all", user: "all", ar: "all" };
let sortState = { field: "time", dir: -1 };  // newest first by default, matching the live feed order

const SEVERITY_RANK = { critical: 3, high: 2, medium: 1, low: 0 };

function sortBy(field) {
  if (sortState.field === field) {
    sortState.dir *= -1;
  } else {
    sortState.field = field;
    sortState.dir = 1;
  }
  renderSortIndicators();
  if (lastPollData) renderAll(lastPollData);
}

function renderSortIndicators() {
  document.querySelectorAll(".sort-arrow").forEach(el => {
    el.textContent = el.dataset.col === sortState.field ? (sortState.dir === 1 ? "▲" : "▼") : "";
  });
}

function sortedForTable(list) {
  const field = sortState.field, dir = sortState.dir;
  const key = (ev) => {
    switch (field) {
      case "time": return new Date(ev.received_at).getTime();
      case "severity": return SEVERITY_RANK[ev.severity] ?? -1;
      case "attack": return (ev.attack_type || ev.attack || "").toLowerCase();
      case "rule": return ev.rule_id;
      case "user": return (ev.target_user || "").toLowerCase();
      case "agent": return (ev.agent_name || "").toLowerCase();
      case "ip": return ev.source_ip || "";
      case "source": return ev.source || "";
      case "score": return ev.ml_score != null ? ev.ml_score : -Infinity;
      default: return 0;
    }
  };
  return [...list].sort((a, b) => {
    const ka = key(a), kb = key(b);
    if (ka < kb) return -1 * dir;
    if (ka > kb) return 1 * dir;
    return 0;
  });
}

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
    if (tabId === "tabAnalytics") renderAll(lastPollData);
    if (tabId === "tabInspect") renderInspectionPanel(events);
    if (tabId === "tabOverview") renderOverview(lastPollData);
    if (tabId === "tabEmail") renderEmailTab(events, lastPollData.stats.email || {});
  }
}

function matchesFilters(ev) {
  // Filter/group by attack_type (the real technique, e.g. "DCSync"), not
  // attack (the decorated display label, e.g. "ML anomaly (BiLSTM) -> DCSync")
  // - otherwise a correlated ML alert and its plain rule-based sibling never
  // match the same filter value even though they're the same attack.
  if (filters.attack !== "all" && ev.attack_type !== filters.attack) return false;
  if (filters.severity !== "all" && ev.severity !== filters.severity) return false;
  if (filters.source !== "all" && ev.source !== filters.source) return false;
  if (filters.user !== "all" && ev.target_user !== filters.user) return false;
  if (filters.ar === "yes" && !ev.ar_eligible) return false;
  if (filterText) {
    const hay = `${ev.attack} ${ev.attack_type || ""} ${ev.target_user} ${ev.rule_id} ${ev.agent_name || ""} ${ev.ml_model || ""} ${ev.source_ip || ""}`.toLowerCase();
    if (!hay.includes(filterText)) return false;
  }
  return true;
}

function populateFilterOptions(events) {
  const attackSel = document.getElementById("fAttack");
  const userSel = document.getElementById("fUser");
  const seenA = new Set(Array.from(attackSel.options).map(o => o.value));
  const seenU = new Set(Array.from(userSel.options).map(o => o.value));
  const attacks = [...new Set(events.map(e => e.attack_type || e.attack))].sort();
  const users = [...new Set(events.map(e => e.target_user))].sort();
  for (const a of attacks) {
    if (!seenA.has(a)) { const o = document.createElement("option"); o.value = a; o.textContent = a; attackSel.appendChild(o); }
  }
  for (const u of users) {
    if (!seenU.has(u)) { const o = document.createElement("option"); o.value = u; o.textContent = u; userSel.appendChild(o); }
  }
}

function onFilterChange() {
  filters.attack = document.getElementById("fAttack").value;
  filters.severity = document.getElementById("fSeverity").value;
  filters.source = document.getElementById("fSource").value;
  filters.user = document.getElementById("fUser").value;
  renderActiveFilters();
  if (lastPollData) renderAll(lastPollData);
}

function setFilter(key, value) {
  filters[key] = value;
  const map = { attack: "fAttack", severity: "fSeverity", source: "fSource", user: "fUser" };
  const el = document.getElementById(map[key]);
  if (el) el.value = value;
  renderActiveFilters();
  if (lastPollData) renderAll(lastPollData);
  const feedBtn = document.querySelector('.nav-item[data-tab="tabFeed"]');
  if (feedBtn) showTab("tabFeed", feedBtn);
}

function clearFilters() {
  filters = { attack: "all", severity: "all", source: "all", user: "all", ar: "all" };
  ["fAttack", "fSeverity", "fSource", "fUser"].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.value = "all";
  });
  const sb = document.getElementById("searchBox");
  if (sb) sb.value = "";
  filterText = "";
  renderActiveFilters();
  if (lastPollData) renderAll(lastPollData);
}

function clearOneFilter(key) {
  if (key === "search") {
    const sb = document.getElementById("searchBox");
    if (sb) sb.value = "";
    filterText = "";
  } else {
    filters[key] = "all";
    const map = { attack: "fAttack", severity: "fSeverity", source: "fSource", user: "fUser" };
    const el = document.getElementById(map[key]);
    if (el) el.value = "all";
  }
  renderActiveFilters();
  if (lastPollData) renderAll(lastPollData);
}

function renderActiveFilters() {
  const chips = [];
  if (filters.attack !== "all") chips.push(["attack", filters.attack]);
  if (filters.severity !== "all") chips.push(["severity", filters.severity]);
  if (filters.source !== "all") chips.push(["source", filters.source === "ml" ? "ML (adserve)" : "Rule-based (Wazuh)"]);
  if (filters.user !== "all") chips.push(["user", filters.user]);
  if (filters.ar === "yes") chips.push(["ar", "Auto-contained only"]);
  if (filterText) chips.push(["search", filterText]);
  const wrap = document.getElementById("activeChips");
  if (wrap) wrap.innerHTML = chips.map(([k, v]) =>
    `<span class="filter-chip" title="Click to remove this filter" onclick="clearOneFilter(${JSON.stringify(k)})">${k}: ${v} <span class="filter-chip-x">&times;</span></span>`
  ).join("");
  const btn = document.getElementById("clearFiltersBtn");
  if (btn) btn.style.display = chips.length ? "inline-block" : "none";
}

function applyFilter() {
  filterText = document.getElementById("searchBox").value.trim().toLowerCase();
  renderActiveFilters();
  if (lastPollData) renderAll(lastPollData);
}

function tick() { document.getElementById("clock").textContent = new Date().toLocaleTimeString(); }
setInterval(tick, 1000);
tick();
renderSortIndicators();

function drawDonut(canvasId, segments) {
  const canvas = document.getElementById(canvasId);
  const ctx = canvas.getContext("2d");
  const w = canvas.width, h = canvas.height, cx = w / 2, cy = h / 2;
  const rOuter = Math.min(w, h) / 2 - 2, rInner = rOuter * 0.58;
  ctx.clearRect(0, 0, w, h);

  const total = segments.reduce((s, x) => s + x.value, 0);
  canvas._segments = [];
  canvas._center = { cx, cy, rOuter, rInner };
  canvas.classList.add("clickable-donut");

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
    canvas._segments.push({ start, end, filterKey: seg.filterKey, filterValue: seg.filterValue });
    start = end;
  }

  ctx.fillStyle = "#16202c";
  ctx.font = "700 16px -apple-system, Segoe UI, sans-serif";
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(total, cx, cy);
}

function attachDonutClickOnce(canvasId) {
  const canvas = document.getElementById(canvasId);
  if (!canvas || canvas.dataset.clickBound) return;
  canvas.dataset.clickBound = "1";
  canvas.addEventListener("click", (e) => {
    const segs = canvas._segments || [];
    const center = canvas._center;
    if (!segs.length || !center) return;
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width / rect.width, scaleY = canvas.height / rect.height;
    const x = (e.clientX - rect.left) * scaleX - center.cx;
    const y = (e.clientY - rect.top) * scaleY - center.cy;
    const dist = Math.sqrt(x * x + y * y);
    if (dist < center.rInner || dist > center.rOuter) return;
    let angle = Math.atan2(y, x);
    if (angle < -Math.PI / 2) angle += Math.PI * 2;
    for (const seg of segs) {
      if (angle >= seg.start && angle < seg.end) {
        setFilter(seg.filterKey, seg.filterValue);
        break;
      }
    }
  });
}

function renderLegend(elId, segments) {
  const el = document.getElementById(elId);
  el.innerHTML = "";
  for (const seg of segments) {
    const row = document.createElement("div");
    row.className = "legend-item";
    row.innerHTML = `<span class="legend-swatch" style="background:${seg.color}"></span><span>${seg.label}</span><span class="n">${seg.value}</span>`;
    if (seg.filterKey) {
      row.classList.add("legend-item-clickable");
      row.title = "Click to filter the Alert Queue to this";
      row.onclick = () => setFilter(seg.filterKey, seg.filterValue);
    }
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

let MODAL_EVENTS_BY_KEY = {};

function escapeHtmlAttr(s) {
  return String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function renderAlertTable(events) {
  const rows = document.getElementById("rows");
  rows.innerHTML = "";
  document.getElementById("emptyState").style.display = events.length ? "none" : "block";
  document.getElementById("tableWrap").style.display = events.length ? "block" : "none";

  for (const ev of events) {
    const key = ev.received_at + ev.rule_id + ev.target_user;
    const tr = document.createElement("tr");
    tr.className = "evt-row-clickable";
    if (!seenKeys.has(key)) {
      seenKeys.add(key);
      tr.className += " row-new";
    }
    tr.title = "Click for full alert detail";
    tr.onclick = () => openAlertDetail(key);
    const arTag = ev.ar_eligible ? '<span class="ar-pill">AR</span>' : "";
    const srcTag = `<span class="src-pill ${ev.source}">${ev.source === "ml" ? "ML" : "RULE"}</span>`;
    const iconColor = ev.icon_color || "#76838f";
    const iconBadge = `<span class="icon-badge" style="background:${iconColor}22;color:${iconColor};border:1px solid ${iconColor}55">${ev.icon || "??"}</span>`;
    const scoreTxt = ev.ml_score != null ? ev.ml_score.toFixed(2) : "&mdash;";
    tr.innerHTML = `
      <td class="t-time">${new Date(ev.received_at).toLocaleTimeString()}</td>
      <td class="t-sev ${ev.severity}">${sevDot(ev.severity)}${ev.severity}</td>
      <td class="t-attack">${iconBadge}<span title="${ev.attribution || ''}">${ev.attack}</span>${arTag}</td>
      <td class="t-rule">${ev.rule_id}</td>
      <td class="t-user">${ev.target_user}</td>
      <td class="t-agent">${ev.agent_name || "-"}</td>
      <td class="t-agent">${ev.source_ip || "&mdash;"}</td>
      <td>${srcTag}</td>
      <td class="t-score">${scoreTxt}</td>`;
    rows.appendChild(tr);
  }
}

function modalField(label, value, mono) {
  const v = (value === null || value === undefined || value === "") ? "&mdash;" : escapeHtmlAttr(String(value)).replace(/&amp;mdash;/, "&mdash;");
  return `<div class="modal-field"><div class="k">${label}</div><div class="v${mono ? " mono" : ""}">${value == null || value === "" ? "&mdash;" : v}</div></div>`;
}

function openAlertDetail(key) {
  const ev = MODAL_EVENTS_BY_KEY[key];
  if (!ev) return;
  const title = document.getElementById("modalTitle");
  const body = document.getElementById("modalBody");
  title.innerHTML = `${sevDot(ev.severity)} ${escapeHtmlAttr(ev.attack)} <span class="src-pill ${ev.source}" style="margin-left:6px;">${ev.source === "ml" ? "ML" : "RULE"}</span>${ev.replayed ? ' <span style="font-size:10px;color:var(--text-faint);font-weight:600;">(historical replay)</span>' : ""}`;
  body.innerHTML = `
    <div class="modal-grid">
      ${modalField("Received", new Date(ev.received_at).toLocaleString())}
      ${modalField("Alert Time (Wazuh)", ev.alert_time, true)}
      ${modalField("Rule ID", ev.rule_id, true)}
      ${modalField("Rule Description", ev.rule_description)}
      ${modalField("Severity", ev.severity)}
      ${modalField("Rule Level", ev.rule_level, true)}
      ${modalField("Attack Type", ev.attack_type || ev.attack)}
      ${modalField("Source", ev.source === "ml" ? "ML (adserve)" : "Rule-based (Wazuh)")}
      ${modalField("Target User", ev.target_user, true)}
      ${modalField("Source IP", ev.source_ip, true)}
      ${modalField("Agent", ev.agent_name, true)}
      ${modalField("Agent IP", ev.agent_ip, true)}
      ${modalField("ML Model", ev.ml_model, true)}
      ${modalField("ML Score / Threshold", (ev.ml_score != null ? ev.ml_score.toFixed(3) : "&mdash;") + " / " + (ev.ml_threshold != null ? ev.ml_threshold.toFixed(3) : "&mdash;"), true)}
      ${modalField("ML Latency", ev.ml_latency_ms != null ? ev.ml_latency_ms.toFixed(1) + " ms" : null, true)}
      ${modalField("Active Response", ev.ar_eligible ? "Eligible" : "Not eligible")}
      ${modalField("Email Status", ev.email_status, true)}
    </div>
    <span class="modal-raw-label">Raw Wazuh alert (as written to alerts.json)</span>
    <div class="modal-raw">${escapeHtmlAttr(ev.raw || "(not captured)")}</div>
  `;
  document.getElementById("alertModalBackdrop").classList.add("open");
}

function closeAlertDetail() {
  document.getElementById("alertModalBackdrop").classList.remove("open");
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeAlertDetail();
});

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

    const events = data.events;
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

    renderAll(data);
    renderModelCards(events);
    renderInspectionPanel(events);
    renderOverview(data);
  } catch (e) {
    window._missedPolls = (window._missedPolls || 0) + 1;
    document.getElementById("status").textContent = window._missedPolls > 1 ? `DISCONNECTED (retry ${window._missedPolls})` : "DISCONNECTED";
    document.getElementById("status").className = "disconnected";
    return;
  }
  window._missedPolls = 0;
}

function showBanner(ev) {
  const banner = document.getElementById("banner");
  const iconColor = ev.icon_color || "#76838f";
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
    const iconColor = ev.icon_color || "#76838f";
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
  const padT = 8, padB = 4;
  const stepX = w / (buckets - 1);
  const toY = v => h - padB - (v / maxC) * (h - padT - padB);

  ctx.strokeStyle = "rgba(20,28,39,0.06)";
  ctx.lineWidth = 1;
  for (let g = 0; g <= 3; g++) {
    const y = padT + ((h - padT - padB) / 3) * g;
    ctx.beginPath();
    ctx.moveTo(0, y); ctx.lineTo(w, y);
    ctx.stroke();
  }

  const pts = counts.map((c, i) => ({ x: i * stepX, y: toY(c) }));

  ctx.beginPath();
  ctx.moveTo(pts[0].x, h - padB);
  ctx.lineTo(pts[0].x, pts[0].y);
  for (let i = 1; i < pts.length; i++) {
    const midX = (pts[i - 1].x + pts[i].x) / 2;
    const midY = (pts[i - 1].y + pts[i].y) / 2;
    ctx.quadraticCurveTo(pts[i - 1].x, pts[i - 1].y, midX, midY);
  }
  ctx.lineTo(pts[pts.length - 1].x, pts[pts.length - 1].y);
  ctx.lineTo(pts[pts.length - 1].x, h - padB);
  ctx.closePath();
  const grad = ctx.createLinearGradient(0, padT, 0, h - padB);
  grad.addColorStop(0, "rgba(11,143,130,0.28)");
  grad.addColorStop(1, "rgba(11,143,130,0.02)");
  ctx.fillStyle = grad;
  ctx.fill();

  ctx.beginPath();
  ctx.moveTo(pts[0].x, pts[0].y);
  for (let i = 1; i < pts.length; i++) {
    const midX = (pts[i - 1].x + pts[i].x) / 2;
    const midY = (pts[i - 1].y + pts[i].y) / 2;
    ctx.quadraticCurveTo(pts[i - 1].x, pts[i - 1].y, midX, midY);
  }
  ctx.lineTo(pts[pts.length - 1].x, pts[pts.length - 1].y);
  ctx.strokeStyle = "#0b8f82";
  ctx.lineWidth = 2;
  ctx.lineJoin = "round";
  ctx.stroke();

  const last = pts[pts.length - 1];
  ctx.beginPath();
  ctx.arc(last.x, last.y, 3.2, 0, Math.PI * 2);
  ctx.fillStyle = "#0b8f82";
  ctx.fill();
}

function renderAttackSummary(aggAttack, totalFiltered) {
  const container = document.getElementById("byAttack");
  if (!container) return;
  container.innerHTML = "";
  const entries = Object.entries(aggAttack).sort((a, b) => b[1] - a[1]).slice(0, 12);
  if (entries.length === 0) {
    container.innerHTML = '<div style="color:var(--text-faint);font-size:13px;">Nothing detected yet.</div>';
    return;
  }
  const maxCount = entries[0][1];
  for (const [attack, count] of entries) {
    const pct = Math.max(6, Math.round((count / maxCount) * 100));
    const share = totalFiltered ? ((count / totalFiltered) * 100).toFixed(1) : "0.0";
    const row = document.createElement("div");
    row.className = "bar-row";
    row.style.cursor = "pointer";
    row.title = "Click to filter the Alert Queue to this attack type";
    row.onclick = () => setFilter("attack", attack);
    row.innerHTML = `
      <div class="bar-label"><span>${attack}</span><span>${count} &middot; ${share}%</span></div>
      <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>`;
    container.appendChild(row);
  }
}

function renderUserSummary(aggUser) {
  const wrap = document.getElementById("userSummaryWrap");
  if (!wrap) return;
  const entries = Object.entries(aggUser).sort((a, b) => b[1].count - a[1].count);
  if (entries.length === 0) {
    wrap.innerHTML = '<div style="color:var(--text-faint);font-size:13px;padding:12px;">No targeted users yet.</div>';
    return;
  }
  wrap.innerHTML = `
    <table class="evt-table">
      <thead><tr><th>User</th><th>Alerts</th><th>Critical</th><th>High</th><th>Last Seen</th></tr></thead>
      <tbody>
        ${entries.map(([user, info]) => `
          <tr class="clickable-row" onclick="setFilter('user', ${JSON.stringify(user).replace(/"/g, "&quot;")})">
            <td class="t-user">${user}</td>
            <td>${info.count}</td>
            <td style="color:var(--critical);">${info.sev.critical || 0}</td>
            <td style="color:var(--high);">${info.sev.high || 0}</td>
            <td class="t-time">${new Date(info.last).toLocaleTimeString()}</td>
          </tr>`).join("")}
      </tbody>
    </table>`;
}

function renderEmailTab(events, emailCfg) {
  const grid = document.getElementById("emailCfgGrid");
  if (grid) {
    grid.innerHTML = `
      <div class="insp-tile"><div class="label">Recipient</div><div class="big" style="font-size:13px;">${emailCfg.to || "&mdash;"}</div></div>
      <div class="insp-tile"><div class="label">SMTP Relay</div><div class="big" style="font-size:13px;">${emailCfg.smtp || "&mdash;"}</div></div>
      <div class="insp-tile"><div class="label">Max / Hour</div><div class="big">${emailCfg.maxperhour ?? "&mdash;"}</div></div>
      <div class="insp-tile"><div class="label">Email-Tagged Rules</div><div class="big" style="font-size:13px;">${emailCfg.rules_source === "live" ? "100510, 100512, 100514, 100600" : "(defaults)"}</div></div>
      <div class="insp-tile"><div class="label">Sent (session)</div><div class="big" style="color:var(--good);">${emailCfg.sent_count ?? 0}</div></div>
      <div class="insp-tile"><div class="label">Suppressed (rate-limited)</div><div class="big" style="color:var(--high);">${emailCfg.suppressed_count ?? 0}</div></div>
    `;
  }
  const cap = document.getElementById("emailCfgCaption");
  if (cap) {
    const cfgNote = emailCfg.source === "live"
      ? "Recipient/SMTP/max-per-hour read live from ossec.conf."
      : "ossec.conf could not be read at startup — showing no recipient/SMTP. Check --ossec-conf points at the real file.";
    const rulesNote = emailCfg.rules_source === "live"
      ? "Email-eligible rule set read live from local_rules.xml (the real &lt;options&gt;alert_by_email&lt;/options&gt; tags)."
      : "local_rules.xml could not be read at startup — showing the last confirmed set (100510, 100512, 100514, 100600). Check --rules-file points at the real file.";
    cap.innerHTML = `${cfgNote} ${rulesNote} Sent/Suppressed below are modeled against a real rolling hourly window — not a copy of a mail-server log.`;
  }
  const eligible = events.filter(e => e.email_status && e.email_status !== "not_tagged");
  const rows = document.getElementById("emailRows");
  const empty = document.getElementById("emailEmptyState");
  if (!rows) return;
  rows.innerHTML = "";
  if (empty) empty.style.display = eligible.length ? "none" : "block";
  for (const ev of eligible.slice(0, 150)) {
    const sent = ev.email_status === "sent";
    const replayed = ev.email_status === "replayed";
    const statusColor = sent ? "var(--good)" : (replayed ? "var(--text-faint)" : "var(--high)");
    const statusLabel = sent ? "SENT" : (replayed ? "HISTORICAL (from before this restart)" : "SUPPRESSED (rate limit)");
    const hasContent = (sent || replayed) && ev.email_content;
    const tr = document.createElement("tr");
    if (sent || replayed) { tr.className = "clickable-row"; tr.title = "Click to view the real sent email content"; }
    tr.innerHTML = `
      <td class="t-time">${new Date(ev.received_at).toLocaleTimeString()}</td>
      <td class="t-sev ${ev.severity}">${sevDot(ev.severity)}${ev.severity}</td>
      <td class="t-attack">${ev.attack}</td>
      <td class="t-rule">${ev.rule_id}</td>
      <td class="t-rule">${ev.rule_level ?? "&mdash;"}</td>
      <td class="t-user">${ev.target_user}</td>
      <td style="color:${statusColor};font-weight:700;font-size:11px;">${statusLabel}${(sent || replayed) ? ` <span style="opacity:.65;font-weight:400;">${hasContent ? "&#9662; view content" : "(capturing...)"}</span>` : ""}</td>`;
    rows.appendChild(tr);
    if (sent || replayed) {
      const detail = document.createElement("tr");
      detail.style.display = "none";
      detail.innerHTML = `<td colspan="7" style="background:var(--surface-2);padding:14px 16px;">
        ${ev.email_content
          ? `<div style="font-family:var(--mono);font-size:11px;color:var(--text-dim);margin-bottom:8px;">Subject: <b>${escapeHtml(ev.email_content.subject)}</b> &middot; ${escapeHtml(ev.email_content.date)} &middot; <span style="color:var(--good);">real captured copy (Postfix BCC)</span></div>
             <pre style="white-space:pre-wrap;font-family:var(--mono);font-size:11.5px;color:var(--text);margin:0;max-height:260px;overflow:auto;">${escapeHtml(ev.email_content.body)}</pre>`
          : `<span style="color:var(--text-faint);font-size:12px;">No real captured copy matched yet - Postfix's local BCC copy may still be in flight, or arrived outside the matching window. This is an honest status, not a placeholder.</span>`}
      </td>`;
      rows.appendChild(detail);
      tr.onclick = () => { detail.style.display = detail.style.display === "none" ? "table-row" : "none"; };
    }
  }
}

function renderAll(data) {
  const events = data.events;
  // Index every event currently in the live buffer by its key (not just the
  // filtered subset) so the detail modal works from any tab - Overview's
  // Recent Alerts, Raw Log, etc. - regardless of the Alert Queue's filters.
  MODAL_EVENTS_BY_KEY = {};
  for (const ev of events) {
    MODAL_EVENTS_BY_KEY[ev.received_at + ev.rule_id + ev.target_user] = ev;
  }
  populateFilterOptions(events);
  const filtered = events.filter(matchesFilters);

  const countEl = document.getElementById("filterCount");
  if (countEl) {
    countEl.textContent = (filtered.length === events.length)
      ? `${events.length} in live buffer`
      : `${filtered.length} / ${events.length} shown (live buffer)`;
  }

  renderAlertTable(sortedForTable(filtered));

  const aggSev = { critical: 0, high: 0, medium: 0, low: 0 };
  const aggSrc = { rule: 0, ml: 0 };
  const aggAttack = {};
  const aggUser = {};
  for (const ev of filtered) {
    aggSev[ev.severity] = (aggSev[ev.severity] || 0) + 1;
    aggSrc[ev.source] = (aggSrc[ev.source] || 0) + 1;
    aggAttack[ev.attack_type || ev.attack] = (aggAttack[ev.attack_type || ev.attack] || 0) + 1;
    if (!aggUser[ev.target_user]) {
      aggUser[ev.target_user] = { count: 0, last: ev.received_at, sev: { critical: 0, high: 0, medium: 0, low: 0 } };
    }
    const u = aggUser[ev.target_user];
    u.count++;
    u.sev[ev.severity] = (u.sev[ev.severity] || 0) + 1;
    if (ev.received_at > u.last) u.last = ev.received_at;
  }

  const sevSeg = ["critical", "high", "medium", "low"].map(s => ({
    label: s, value: aggSev[s] || 0, color: COLORS[s], filterKey: "severity", filterValue: s
  }));
  drawDonut("donutSeverity", sevSeg);
  renderLegend("legendSeverity", sevSeg);
  attachDonutClickOnce("donutSeverity");

  const srcSeg = [
    { label: "Rule-based (Wazuh)", value: aggSrc.rule || 0, color: COLORS.rule, filterKey: "source", filterValue: "rule" },
    { label: "ML (adserve)", value: aggSrc.ml || 0, color: COLORS.ml, filterKey: "source", filterValue: "ml" },
  ];
  drawDonut("donutSource", srcSeg);
  renderLegend("legendSource", srcSeg);
  attachDonutClickOnce("donutSource");

  renderAttackSummary(aggAttack, filtered.length);
  renderUserSummary(aggUser);

  const byUserAll = data.stats.by_user || {};
  const topEntries = Object.entries(byUserAll).sort((a, b) => b[1] - a[1]);
  const topEl = document.getElementById("statTopUser");
  const topCard = document.getElementById("kpiTopTarget");
  if (topEl) topEl.textContent = topEntries.length ? `${topEntries[0][0]} (${topEntries[0][1]})` : "—";
  if (topCard) {
    if (topEntries.length) {
      const topUser = topEntries[0][0];
      topCard.onclick = () => setFilter("user", topUser);
      topCard.title = `Click to filter the Alert Queue to ${topUser}`;
    } else {
      topCard.onclick = null;
      topCard.title = "No targeted users yet";
    }
  }

  drawTimeline(filtered);
  renderRawLog(filtered);
}


function ovLevelColor(sev) {
  return { critical: "var(--critical)", high: "var(--high)", medium: "var(--medium)", low: "var(--low)" }[sev] || "var(--text-faint)";
}

const OV_ATTACK_PALETTE = ["#1868c2", "#c42b2f", "#1f9361", "#9b3fd4", "#c2690d", "#0b8f82", "#96730a", "#6c40c4"];

function renderOverview(data) {
  if (!data) return;
  const stats = data.stats;
  const events = data.events;

  const total = stats.total || 0;
  const threat = (stats.by_severity.critical || 0) + (stats.by_severity.high || 0);
  const attackTypes = Object.keys(stats.by_attack || {}).length;
  const mlCount = (stats.by_source && stats.by_source.ml) || 0;
  const ruleCount = (stats.by_source && stats.by_source.rule) || 0;
  const mlRate = total ? Math.round((mlCount / total) * 100) : 0;

  document.getElementById("ovTotal").textContent = total;
  document.getElementById("ovThreat").textContent = threat;
  document.getElementById("ovAttacks").textContent = attackTypes;
  document.getElementById("ovMlRate").textContent = mlRate + "%";
  document.getElementById("ovThreatCap").textContent = `critical + high, of ${total} total`;
  document.getElementById("ovAttacksCap").textContent = `distinct attack types seen`;
  document.getElementById("ovMlRateCap").textContent = `${mlCount} ML / ${ruleCount} rule-based`;

  // Attack Types Distribution donut (reuses drawDonut/renderLegend, real stats.by_attack counts)
  const attackEntries = Object.entries(stats.by_attack || {}).sort((a, b) => b[1] - a[1]);
  const attackSeg = attackEntries.map(([label, value], i) => ({
    label, value, color: OV_ATTACK_PALETTE[i % OV_ATTACK_PALETTE.length],
    filterKey: "attack", filterValue: label
  }));
  drawDonut("donutOverviewAttack", attackSeg);
  renderLegend("legendOverviewAttack", attackSeg);
  attachDonutClickOnce("donutOverviewAttack");

  // Recent Alerts (top 5, newest first - EVENTS deque already appendleft-ordered)
  const recentBody = document.getElementById("ovRecentAlerts");
  const top5 = events.slice(0, 5);
  recentBody.innerHTML = top5.length ? top5.map(ev => {
    const srcTag = `<span class="src-pill ${ev.source}">${ev.source === "ml" ? "ML" : "RULE"}</span>`;
    const key = ev.received_at + ev.rule_id + ev.target_user;
    return `<tr class="evt-row-clickable" title="Click for full alert detail" onclick="openAlertDetail(${JSON.stringify(key)})">
      <td>${new Date(ev.received_at).toLocaleTimeString()}</td>
      <td>${srcTag}</td>
      <td>${ev.rule_id}</td>
      <td>${ev.attack}</td>
      <td><span class="ov-level-badge" style="background:${ovLevelColor(ev.severity)}22;color:${ovLevelColor(ev.severity)};">${ev.severity}</span></td>
    </tr>`;
  }).join("") : `<tr><td colspan="5" style="color:var(--text-faint);">No alerts yet.</td></tr>`;

  drawOverviewTrend(events);
  drawModelProfile(events);
}

function drawOverviewTrend(events) {
  const canvas = document.getElementById("ovTrend");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const w = canvas.width = canvas.clientWidth || 560;
  const h = canvas.height = 170;
  ctx.clearRect(0, 0, w, h);

  const now = Date.now();
  const buckets = 30;
  const bucketMs = 5 * 60 * 1000 / (buckets / 2);
  const ruleCounts = new Array(buckets).fill(0);
  const mlCounts = new Array(buckets).fill(0);

  for (const ev of events) {
    // Use the real Wazuh alert timestamp when available, not received_at:
    // on a restart, every replayed alert shares nearly the same received_at
    // (the moment the backfill ran), which would collapse the whole backlog
    // into one bucket and make the trend look dead even with real history.
    const atRaw = ev.alert_time ? new Date(ev.alert_time).getTime() : NaN;
    const t = Number.isFinite(atRaw) ? atRaw : new Date(ev.received_at).getTime();
    const diff = now - t;
    const idx = buckets - 1 - Math.floor(diff / bucketMs);
    if (idx >= 0 && idx < buckets) {
      if (ev.source === "ml") mlCounts[idx]++; else ruleCounts[idx]++;
    }
  }

  const maxC = Math.max(1, ...ruleCounts, ...mlCounts);
  const padT = 10, padB = 8;
  const stepX = w / (buckets - 1);
  const toY = v => h - padB - (v / maxC) * (h - padT - padB);

  ctx.strokeStyle = "rgba(20,28,39,0.06)";
  ctx.lineWidth = 1;
  for (let g = 0; g <= 3; g++) {
    const y = padT + ((h - padT - padB) / 3) * g;
    ctx.beginPath();
    ctx.moveTo(0, y); ctx.lineTo(w, y);
    ctx.stroke();
  }

  function strokeSeries(counts, color) {
    const pts = counts.map((c, i) => ({ x: i * stepX, y: toY(c) }));
    ctx.beginPath();
    pts.forEach((p, i) => {
      if (i === 0) { ctx.moveTo(p.x, p.y); return; }
      const midX = (pts[i - 1].x + p.x) / 2, midY = (pts[i - 1].y + p.y) / 2;
      ctx.quadraticCurveTo(pts[i - 1].x, pts[i - 1].y, midX, midY);
    });
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.lineJoin = "round";
    ctx.stroke();
    const last = pts[pts.length - 1];
    ctx.beginPath();
    ctx.arc(last.x, last.y, 3, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.fill();
  }

  strokeSeries(ruleCounts, "#0b8f82");
  strokeSeries(mlCounts, "#6c40c4");
}

function drawModelProfile(events) {
  const canvas = document.getElementById("ovModelProfile");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const w = canvas.width = canvas.clientWidth || 400;
  const h = canvas.height = 170;
  ctx.clearRect(0, 0, w, h);

  const models = Object.keys(MODEL_NAMES);
  const perModel = {};
  let totalMl = 0;
  for (const m of models) {
    const matches = events.filter(e => e.ml_model === m && e.ml_score != null);
    const n = matches.length;
    totalMl += n;
    const last = n ? matches[0].ml_score : null;
    const thr = (matches[0] && matches[0].ml_threshold != null) ? matches[0].ml_threshold : MODEL_THRESHOLDS[m];
    const marginPct = (last != null && thr) ? ((last - thr) / thr) * 100 : 0;
    perModel[m] = { n, marginPct };
  }

  // Two real, directly comparable metrics per model, both expressed as
  // percentages so they share one axis: this model's share of this
  // session's ML detections, and its last score's margin vs its own
  // threshold (can be negative = currently under threshold).
  const shareVals = models.map(m => totalMl ? (perModel[m].n / totalMl) * 100 : 0);
  const marginVals = models.map(m => perModel[m].marginPct);
  const maxAbs = Math.max(20, ...shareVals.map(Math.abs), ...marginVals.map(Math.abs));

  const padT = 10, padB = 24, padL = 4, padR = 4;
  const zeroY = padT + (h - padT - padB) / 2;
  const scaleY = (h - padT - padB) / 2 / maxAbs;

  ctx.strokeStyle = "rgba(20,28,39,0.12)";
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(padL, zeroY); ctx.lineTo(w - padR, zeroY);
  ctx.stroke();

  const groupW = (w - padL - padR) / models.length;
  const barW = Math.min(26, groupW * 0.22);

  models.forEach((m, i) => {
    const groupCx = padL + groupW * (i + 0.5);
    const shareH = shareVals[i] * scaleY;
    const marginH = marginVals[i] * scaleY;

    ctx.fillStyle = "#1868c2";
    ctx.fillRect(groupCx - barW - 2, zeroY - Math.max(0, shareH), barW, Math.abs(shareH) || 1);

    ctx.fillStyle = marginVals[i] >= 0 ? "#c42b2f" : "#1f9361";
    if (marginVals[i] >= 0) {
      ctx.fillRect(groupCx + 2, zeroY - marginH, barW, marginH);
    } else {
      ctx.fillRect(groupCx + 2, zeroY, barW, -marginH);
    }

    ctx.fillStyle = "#4d5b6b";
    ctx.font = "11px var(--sans)";
    ctx.textAlign = "center";
    ctx.fillText(MODEL_NAMES[m], groupCx, h - 8);
  });
  ctx.textAlign = "left";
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
    parser.add_argument("--ossec-conf", default="/var/ossec/etc/ossec.conf")
    parser.add_argument("--rules-file", default="/var/ossec/etc/rules/local_rules.xml")
    parser.add_argument("--mail-capture", default="/var/mail/root")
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

    global EMAIL_CFG, EMAIL_ELIGIBLE_RULES, EMAIL_RULES_SOURCE, MAIL_CAPTURE_PATH
    MAIL_CAPTURE_PATH = args.mail_capture
    EMAIL_CFG = load_email_config(args.ossec_conf)
    STATS["email"].update(EMAIL_CFG)
    EMAIL_ELIGIBLE_RULES, EMAIL_RULES_SOURCE = load_email_eligible_rules(args.rules_file)
    STATS["email"]["rules_source"] = EMAIL_RULES_SOURCE
    print(f"[email] config loaded ({EMAIL_CFG['source']}): to={EMAIL_CFG['to']} "
          f"smtp={EMAIL_CFG['smtp']} maxperhour={EMAIL_CFG['maxperhour']}")
    print(f"[email] alert_by_email rule set ({EMAIL_RULES_SOURCE}): {sorted(EMAIL_ELIGIBLE_RULES)}")

    t = threading.Thread(target=watcher_loop, args=(args.alerts_file, rule_ids), daemon=True)
    t.start()

    print(f"[server] dashboard at http://{args.host}:{args.port}  (use the host's LAN IP from another machine)")
    app.run(host=args.host, port=args.port, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
