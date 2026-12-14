#!/usr/bin/env python3
import json
import os
import subprocess
from datetime import datetime

BASE = "/mnt/hgfs/raw"
ARCHIVES = "/var/ossec/logs/archives/archives.json"
ALERTS = "/var/ossec/logs/alerts/alerts.json"
RULES = "/var/ossec/etc/rules/local_rules.xml"
REPORT = BASE + "/final_wazuh_report.txt"
EVIDENCE = BASE + "/kerberos_evidence.txt"
DATASET = BASE + "/kerberos_dataset.jsonl"

os.makedirs(BASE, exist_ok=True)
report = []

def log(message=""):
    print(message)
    report.append(str(message))

def command(args):
    try:
        p = subprocess.run(args, capture_output=True, text=True,
                           timeout=45, check=False)
        return p.returncode, (p.stdout + p.stderr).strip()
    except Exception as e:
        return 1, str(e)

def events(path):
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue

def win_fields(e):
    win = e.get("data", {}).get("win", {})
    return win.get("system", {}), win.get("eventdata", {})

log("=" * 70)
log("WAZUH ACTIVE DIRECTORY LAB - FINAL DIAGNOSTICS")
log("Generated: " + datetime.now().astimezone().isoformat())
log("=" * 70)

# 1. Manager status
log("\n[1] WAZUH MANAGER")
rc, out = command(["systemctl", "is-active", "wazuh-manager"])
log("Status: " + (out or "unknown"))
log("Result: " + ("PASS" if rc == 0 else "CHECK REQUIRED"))

# 2. Configuration test
log("\n[2] ANALYSIS CONFIGURATION")
rc, out = command(["/var/ossec/bin/wazuh-analysisd", "-t"])
log("Exit code: " + str(rc))
log(out or "No diagnostic output")
log("Result: " + ("PASS" if rc == 0 else "CHECK REQUIRED"))

# 3. Rules
log("\n[3] CUSTOM RULE DEFINITIONS")
if os.path.isfile(RULES):
    with open(RULES, encoding="utf-8", errors="replace") as f:
        text = f.read()
    for rid in ("100510", "100511"):
        present = ('id="' + rid + '"' in text or
                   "id='" + rid + "'" in text)
        log(f"Rule {rid}: " + ("FOUND IN FILE" if present else "NOT FOUND"))
else:
    log("Rules file missing: " + RULES)

# 4. Archives and evidence
log("\n[4] ARCHIVED KERBEROS EVENTS")
counts = {"4768": 0, "4769": 0}
selected = []
if os.path.isfile(ARCHIVES):
    for e in events(ARCHIVES):
        system, data = win_fields(e)
        eid = str(system.get("eventID", ""))
        if eid not in counts:
            continue
        counts[eid] += 1
        agent = e.get("agent", {})
        if agent.get("name") != "DC01":
            continue
        selected.append({
            "timestamp": e.get("timestamp"),
            "agent": agent.get("name"),
            "computer": system.get("computer"),
            "event_id": eid,
            "account": data.get("targetUserName"),
            "service": data.get("serviceName"),
            "source_ip": data.get("ipAddress"),
            "ticket_encryption_type": data.get("ticketEncryptionType"),
            "pre_authentication_type": data.get("preAuthType"),
            "status": data.get("status")
        })
else:
    log("Archive file missing: " + ARCHIVES)

log("Total 4768 events: " + str(counts["4768"]))
log("Total 4769 events: " + str(counts["4769"]))
log("DC01 events extracted: " + str(len(selected)))

with open(EVIDENCE, "w", encoding="utf-8") as f:
    for e in selected:
        f.write("=" * 55 + "\n")
        f.write(f"Timestamp: {e['timestamp'] or 'N/A'}\n")
        f.write(f"Agent: {e['agent'] or 'N/A'}\n")
        f.write(f"Computer: {e['computer'] or 'N/A'}\n")
        f.write(f"Event ID: {e['event_id']}\n")
        f.write(f"Account: {e['account'] or 'N/A'}\n")
        f.write(f"Service: {e['service'] or 'N/A'}\n")
        f.write(f"Source IP: {e['source_ip'] or 'N/A'}\n")
        f.write("Encryption type: " +
                str(e["ticket_encryption_type"] or "N/A") + "\n")
        f.write("Pre-authentication type: " +
                str(e["pre_authentication_type"] or "N/A") + "\n")
        f.write(f"Status: {e['status'] or 'N/A'}\n\n")

with open(DATASET, "w", encoding="utf-8") as f:
    for e in selected:
        f.write(json.dumps(e) + "\n")

log("Evidence file: " + EVIDENCE)
log("JSONL dataset: " + DATASET)

# 5. Custom rule alerts
log("\n[5] ALERTS FOR RULES 100510 AND 100511")
alert_count = 0
if os.path.isfile(ALERTS):
    for e in events(ALERTS):
        rule = e.get("rule", {})
        rid = str(rule.get("id", ""))
        if rid not in ("100510", "100511"):
            continue
        alert_count += 1
        log("Timestamp: " + str(e.get("timestamp", "N/A")))
        log("Rule: " + rid)
        log("Agent: " + str(e.get("agent", {}).get("name", "N/A")))
        log("Description: " + str(rule.get("description", "N/A")))
else:
    log("Alert file missing: " + ALERTS)

log("Matching alerts: " + str(alert_count))
if alert_count == 0:
    log("No matching alerts found in the current alerts.json file.")

# 6. Relevant log file sizes
log("\n[6] LOG FILE SIZES")
for path in (ARCHIVES, ALERTS, "/var/ossec/logs/ossec.log"):
    if os.path.isfile(path):
        log(f"{path}: {os.path.getsize(path):,} bytes")
    else:
        log(f"{path}: NOT FOUND")

log("\n[7] NEXT VALIDATION REQUIREMENTS")
log("- Review the actual rule definitions and decoder fields.")
log("- Test rules against representative Windows events.")
log("- Generate documented, authorized lab attack events.")
log("- Compare detections against the experiment's ground truth.")
log("- Capture a readable screenshot of the Kerberos evidence.")
log("- Record false positives, false negatives, and detection latency.")
log("\nThis report does not claim that an attack was detected.")
log("=" * 70)

with open(REPORT, "w", encoding="utf-8") as f:
    f.write("\n".join(report) + "\n")

print("\nReport saved:", REPORT)
print("Evidence saved:", EVIDENCE)
print("Dataset saved:", DATASET)
