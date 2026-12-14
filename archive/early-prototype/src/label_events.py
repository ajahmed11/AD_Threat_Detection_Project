"""
Labels each event: malicious=1 if its timestamp falls inside a logged attack run's
[start-pad, end+pad] window, else 0. Also tags attack type and run_id.
"""
import json
import sys
import pandas as pd

PAD_SECONDS = 5

def load_runs(runs_path: str) -> pd.DataFrame:
    rows = []
    with open(runs_path) as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    runs = pd.DataFrame(rows)
    runs["start"] = pd.to_datetime(runs["start"], utc=True) - pd.Timedelta(seconds=PAD_SECONDS)
    runs["end"]   = pd.to_datetime(runs["end"], utc=True) + pd.Timedelta(seconds=PAD_SECONDS)
    return runs

def label(events_path: str, runs_path: str, out_path: str):
    events = pd.read_parquet(events_path)
    runs = load_runs(runs_path)

    events["label"] = 0
    events["attack_type"] = None
    events["run_id"] = None

    for _, r in runs.iterrows():
        mask = (events["timestamp"] >= r["start"]) & (events["timestamp"] <= r["end"])
        events.loc[mask, "label"] = 1
        events.loc[mask, "attack_type"] = r["attack"]
        events.loc[mask, "run_id"] = r["run_id"]

    events.to_parquet(out_path, index=False)
    print(events["label"].value_counts())
    print(events.groupby("attack_type").size())

if __name__ == "__main__":
    events_path = sys.argv[1] if len(sys.argv) > 1 else "data/processed/events.parquet"
    runs_path   = sys.argv[2] if len(sys.argv) > 2 else "data/raw/runs-final.jsonl"
    out_path    = sys.argv[3] if len(sys.argv) > 3 else "data/processed/labelled_events.parquet"
    label(events_path, runs_path, out_path)