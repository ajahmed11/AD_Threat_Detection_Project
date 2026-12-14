import json
import pandas as pd
from datetime import datetime, timedelta

ARCHIVES_PATH = "/var/ossec/logs/archives/archives.json"
GROUNDTRUTH_PATH = "/home/ajaj/runs.jsonl"
OUTPUT_CSV = "/home/ajaj/ad_telemetry_dataset.csv"
PAD = timedelta(seconds=5)

ground_truth = []
with open(GROUNDTRUTH_PATH, "r") as f:
    for line in f:
        if line.strip():
            ground_truth.append(json.loads(line.strip()))

for gt in ground_truth:
    gt["start_dt"] = datetime.fromisoformat(gt["start"].replace("Z", "+00:00")) - PAD
    gt["end_dt"] = datetime.fromisoformat(gt["end"].replace("Z", "+00:00")) + PAD

extracted_events = []
with open(ARCHIVES_PATH, "r") as f:
    for line in f:
        try:
            log = json.loads(line.strip())
            timestamp_str = log.get("@timestamp") or log.get("timestamp")
            if not timestamp_str:
                continue
            event_dt = datetime.fromisoformat(timestamp_str.replace("+0000", "+00:00").replace("Z", "+00:00"))
            agent_name = log.get("agent", {}).get("name", "unknown")
            data_win = log.get("data", {}).get("win", {})
            event_id = data_win.get("system", {}).get("eventID")
            if not event_id:
                continue

            label = 0
            attack_type = "benign"
            run_id = "N/A"
            for gt in ground_truth:
                if gt["start_dt"] <= event_dt <= gt["end_dt"]:
                    label = 1
                    attack_type = gt["attack"]
                    run_id = gt["run_id"]
                    break

            extracted_events.append({
                "timestamp": timestamp_str, "agent": agent_name, "event_id": str(event_id),
                "label": label, "attack_type": attack_type, "run_id": run_id
            })
        except Exception:
            continue

df = pd.DataFrame(extracted_events)
df.to_csv(OUTPUT_CSV, index=False)
print(f"Dataset exported. Total events: {len(df)}, Attack labeled events: {(df['label'] == 1).sum()}")
print(df.groupby("attack_type").size())
