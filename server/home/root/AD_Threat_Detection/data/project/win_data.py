import json

path = "/var/ossec/logs/alerts/alerts.json"
found = 0

with open(path, encoding="utf-8", errors="replace") as f:
    for line in f:
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue

        rule = e.get("rule", {})
        if str(rule.get("id", "")) in ("100510", "100511"):
            print(
                e.get("timestamp"),
                "rule=" + str(rule.get("id")),
                "agent=" + str(e.get("agent", {}).get("name")),
                "description=" + str(rule.get("description"))
            )
            found += 1

print("Matching alerts found:", found)
