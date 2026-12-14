
import json
import csv
import os
import hashlib

BASE = "/mnt/hgfs/raw"
SOURCE = os.path.join(BASE, "kerberos_dataset.jsonl")
OUTPUT = os.path.join(BASE, "kerberos_ml_dataset.csv")

FIELDS = [
    "timestamp", "agent", "computer", "event_id",
    "account", "service", "source_ip",
    "ticket_encryption_type", "pre_authentication_type",
    "status", "label", "event_hash"
]

if not os.path.isfile(SOURCE):
    raise SystemExit(f"Dataset not found: {SOURCE}")

rows = []
seen = set()

with open(SOURCE, encoding="utf-8") as f:
    for line in f:
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue

        # Deduplicate exact event records, not merely events
        # sharing the same timestamp or account.
        digest = hashlib.sha256(
            json.dumps(e, sort_keys=True).encode()
        ).hexdigest()

        if digest in seen:
            continue
        seen.add(digest)

        row = {field: e.get(field) for field in FIELDS}
        # Never infer an attack label from event ID alone.
        row["label"] = "unlabeled"
        row["event_hash"] = digest
        rows.append(row)

with open(OUTPUT, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=FIELDS)
    writer.writeheader()
    writer.writerows(rows)

print("Records prepared:", len(rows))
print("Output:", OUTPUT)
print("Labels remain 'unlabeled' until validated against ground truth.")

