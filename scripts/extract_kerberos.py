import json

source = "/var/ossec/logs/archives/archives.json"
destination = "/mnt/hgfs/raw/kerberos_evidence.txt"

count = 0

with open(source, encoding="utf-8", errors="replace") as src, \
     open(destination, "w", encoding="utf-8") as out:

    for line in src:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue

        data = event.get("data", {})
        win = data.get("win", {})
        system = win.get("system", {})
        eventdata = win.get("eventdata", {})
        agent = event.get("agent", {})

        event_id = str(system.get("eventID", ""))

        if event_id not in ("4768", "4769"):
            continue

        if agent.get("name") != "DC01":
            continue

        out.write("=" * 55 + "\n")
        out.write(f"Timestamp: {event.get('timestamp', 'N/A')}\n")
        out.write(f"Computer: {system.get('computer', 'N/A')}\n")
        out.write(f"Event ID: {event_id}\n")
        out.write(f"Account: {eventdata.get('targetUserName', 'N/A')}\n")
        out.write(f"Service: {eventdata.get('serviceName', 'N/A')}\n")
        out.write(f"Source IP: {eventdata.get('ipAddress', 'N/A')}\n")
        out.write(
            f"Ticket encryption: "
            f"{eventdata.get('ticketEncryptionType', 'N/A')}\n"
        )
        out.write(
            f"Pre-authentication type: "
            f"{eventdata.get('preAuthType', 'N/A')}\n"
        )
        out.write(f"Status: {eventdata.get('status', 'N/A')}\n\n")

        count += 1
        if count >= 5:
            break

print(f"Extracted {count} events to {destination}")
