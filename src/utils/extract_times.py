#!/usr/bin/env python3
import json, os, glob, gzip

OUTDIR = "/mnt/hgfs/raw/times"
RULES = ["100510", "100511", "100512", "100513", "100514", "100515", "100600"]

# Current live file, plus any archived daily files under /var/ossec/logs/alerts/<year>/<mon>/
CANDIDATES = ["/var/ossec/logs/alerts/alerts.json"]
CANDIDATES += sorted(glob.glob("/var/ossec/logs/alerts/*/*/ossec-alerts-*.json"))
CANDIDATES += sorted(glob.glob("/var/ossec/logs/alerts/*/*/ossec-alerts-*.json.gz"))

os.makedirs(OUTDIR, exist_ok=True)
times = {r: [] for r in RULES}
files_used = []

for path in CANDIDATES:
    if not os.path.exists(path):
        continue
    files_used.append(path)
    opener = gzip.open if path.endswith(".gz") else open
    try:
        with opener(path, "rt", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                rule = obj.get("rule", {})
                rid = str(rule.get("id", ""))
                if rid in RULES:
                    ts = obj.get("timestamp")
                    if ts:
                        times[rid].append(ts)
    except Exception as e:
        print(f"WARN: could not read {path}: {e}")

print("Files read:")
for p in files_used:
    print(f"  {p}")

for r in RULES:
    # de-dupe (archive + live file can overlap) and sort
    uniq = sorted(set(times[r]))
    out_path = os.path.join(OUTDIR, f"times_{r}.txt")
    with open(out_path, "w") as out:
        out.write("\n".join(uniq) + ("\n" if uniq else ""))
    print(f"rule {r}: {len(uniq)} alerts -> {out_path}")

print("done")
