#!/usr/bin/env python3

import json
import os
import re
import subprocess
from datetime import datetime

ARCHIVES = "/var/ossec/logs/archives/archives.json"
ALERTS = "/var/ossec/logs/alerts/alerts.json"
RULES = "/var/ossec/etc/rules/local_rules.xml"
OUTPUT_DIR = "/mnt/hgfs/raw"
REPORT = os.path.join(OUTPUT_DIR, "wazuh_check_report.txt")
EVIDENCE = os.path.join(OUTPUT_DIR, "kerberos_evidence.txt")

RULE_IDS = {"100510", "100511"}
EVENT_IDS = {"4768", "4769"}
AGENT_FILTER = "DC01"


def run_command(command):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=30,
            check=False
        )
        return result.returncode, (
            result.stdout + result.stderr
        ).strip()
    except Exception as exc:
        return 1, str(exc)


def load_events(path):
    if not os.path.isfile(path):
        print(f"[ERROR] File not found: {path}")
        return

    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            yield event


def get_windows_fields(event):
    data = event.get("data", {})
    win = data.get("win", {})
    return win.get("system", {}), win.get("eventdata", {})


def main():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    report_lines = []
    evidence_lines = []

    def log(message=""):
        print(message)
        report_lines.append(message)

    log("=" * 65)
    log("WAZUH ACTIVE DIRECTORY / KERBEROS DIAGNOSTIC REPORT")
    log(f"Generated: {datetime.now().astimezone().isoformat()}")
    log("=" * 65)

    # 1. Check Wazuh manager
    log("\n[1] WAZUH MANAGER SERVICE")
    rc, output = run_command(
        ["systemctl", "is-active", "wazuh-manager"]
    )
    log(f"Status: {output or 'Unknown'}")
    log(f"Command exit code: {rc}")

    # 2. Validate Wazuh analysis configuration
    log("\n[2] WAZUH ANALYSIS CONFIGURATION")
    rc, output = run_command(
        ["/var/ossec/bin/wazuh-analysisd", "-t"]
    )
    log(f"Exit code: {rc}")
    log(output or "No diagnostic output")
    log("Configuration test: " + ("PASS" if rc == 0 else "CHECK REQUIRED"))

    # 3. Check whether custom rules exist
    log("\n[3] CUSTOM RULES")
    if os.path.isfile(RULES):
        with open(RULES, encoding="utf-8", errors="replace") as file:
            content = file.read()

        for rule_id in sorted(RULE_IDS):
            present = bool(re.search(
                r'<rule\b[^>]*\bid\s*=\s*["\']'
                + re.escape(rule_id) + r'["\']',
                content
            ))
            log(f"Rule {rule_id}: " + ("FOUND" if present else "NOT FOUND"))
    else:
        log(f"Rules file not found: {RULES}")

    # 4. Count and extract Kerberos archive events
    log("\n[4] KERBEROS EVENTS IN ARCHIVES")
    counts = {"4768": 0, "4769": 0}
    extracted = 0

    if os.path.isfile(ARCHIVES):
        for event in load_events(ARCHIVES):
            system, eventdata = get_windows_fields(event)
            event_id = str(system.get("eventID", ""))

            if event_id not in EVENT_IDS:
                continue

            counts[event_id] += 1

            agent = event.get("agent", {})
            if AGENT_FILTER and agent.get("name") != AGENT_FILTER:
                continue

            evidence_lines.extend([
                "=" * 55,
                f"Timestamp: {event.get('timestamp', 'N/A')}",
                f"Agent: {agent.get('name', 'N/A')}",
                f"Computer: {system.get('computer', 'N/A')}",
                f"Event ID: {event_id}",
                f"Account: {eventdata.get('targetUserName', 'N/A')}",
                f"Service: {eventdata.get('serviceName', 'N/A')}",
                f"Source IP: {eventdata.get('ipAddress', 'N/A')}",
                f"Ticket encryption: {eventdata.get('ticketEncryptionType', 'N/A')}",
                f"Pre-authentication type: {eventdata.get('preAuthType', 'N/A')}",
                f"Status: {eventdata.get('status', 'N/A')}",
                ""
            ])
            extracted += 1

        log(f"Total event 4768 records: {counts['4768']}")
        log(f"Total event 4769 records: {counts['4769']}")
        log(f"Agent filter: {AGENT_FILTER or 'None'}")
        log(f"Events extracted for agent: {extracted}")

        with open(EVIDENCE, "w", encoding="utf-8") as file:
            file.write("\n".join(evidence_lines) + "\n")

        log(f"Evidence file: {EVIDENCE}")
    else:
        log(f"Archives file not found: {ARCHIVES}")

    # 5. Search actual Wazuh alerts for the custom rules
    log("\n[5] CUSTOM RULE ALERTS")
    alert_count = 0

    if os.path.isfile(ALERTS):
        for event in load_events(ALERTS):
            rule = event.get("rule", {})
            rule_id = str(rule.get("id", ""))

            if rule_id not in RULE_IDS:
                continue

            alert_count += 1
            log(
                f"Timestamp: {event.get('timestamp', 'N/A')} | "
                f"Rule: {rule_id} | "
                f"Agent: {event.get('agent', {}).get('name', 'N/A')} | "
                f"Description: {rule.get('description', 'N/A')}"
            )

        if alert_count == 0:
            log("No alerts found for rules 100510 and 100511.")
    else:
        log(f"Alerts file not found: {ALERTS}")

    log(f"Matching alerts found: {alert_count}")

    # 6. Save report
    log("\n[6] REPORT SUMMARY")
    log(f"Kerberos events collected: {sum(counts.values())}")
    log(f"Kerberos evidence extracted: {extracted}")
    log(f"Custom rule alerts found: {alert_count}")
    log(f"Report path: {REPORT}")
    log("=" * 65)

    with open(REPORT, "w", encoding="utf-8") as file:
        file.write("\n".join(report_lines) + "\n")

    print("\nCompleted. Review the report and evidence files.")


if __name__ == "__main__":
    main()
