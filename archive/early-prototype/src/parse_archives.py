"""
Parses Wazuh archives.json (one JSON object per line) into a flat Parquet table
with the fields the detection models need. Drops non-Windows/Sysmon noise
(syslog, SCA checks, sudo logs, etc.) since those have no event_id.
"""
import sys
from pathlib import Path
import pandas as pd
import orjson

FIELDS = {
    "timestamp": lambda e: e.get("timestamp"),
    "host":      lambda e: e.get("agent", {}).get("name"),
    "agent_ip":  lambda e: e.get("agent", {}).get("ip"),
    "event_id":  lambda e: e.get("data", {}).get("win", {}).get("system", {}).get("eventID"),
    "account":   lambda e: (
        e.get("data", {}).get("win", {}).get("eventdata", {}).get("targetUserName")
        or e.get("data", {}).get("win", {}).get("eventdata", {}).get("subjectUserName")
    ),
    "src_ip":    lambda e: e.get("data", {}).get("win", {}).get("eventdata", {}).get("ipAddress"),
    "logon_type": lambda e: e.get("data", {}).get("win", {}).get("eventdata", {}).get("logonType"),
    "ticket_enc_type": lambda e: e.get("data", {}).get("win", {}).get("eventdata", {}).get("ticketEncryptionType"),
    "pre_auth_type": lambda e: e.get("data", {}).get("win", {}).get("eventdata", {}).get("preAuthType"),
    "service_name": lambda e: e.get("data", {}).get("win", {}).get("eventdata", {}).get("serviceName"),
    "properties": lambda e: e.get("data", {}).get("win", {}).get("eventdata", {}).get("properties"),
    "image":     lambda e: e.get("data", {}).get("win", {}).get("eventdata", {}).get("image"),
    "parent_image": lambda e: e.get("data", {}).get("win", {}).get("eventdata", {}).get("parentImage"),
    "provider":  lambda e: e.get("data", {}).get("win", {}).get("system", {}).get("providerName"),
}

def parse_file(path: Path) -> list[dict]:
    rows = []
    with open(path, "rb") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                e = orjson.loads(line)
            except orjson.JSONDecodeError:
                continue
            row = {k: fn(e) for k, fn in FIELDS.items()}
            rows.append(row)
    return rows

def main(raw_dir: str, out_path: str):
    all_rows = []
    for p in sorted(Path(raw_dir).glob("archives*.json")):
        print(f"parsing {p}")
        all_rows.extend(parse_file(p))

    df = pd.DataFrame(all_rows)
    before = len(df)
    df = df.dropna(subset=["event_id"])
    print(f"dropped {before - len(df)} non-Windows/non-Sysmon rows (no event_id)")

    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp").reset_index(drop=True)

    df.to_parquet(out_path, index=False)
    print(f"wrote {len(df)} rows to {out_path}")

if __name__ == "__main__":
    raw_dir = sys.argv[1] if len(sys.argv) > 1 else "data/raw/archives"
    out_path = sys.argv[2] if len(sys.argv) > 2 else "data/processed/events.parquet"
    main(raw_dir, out_path)