#!/usr/bin/env python3
"""
score_wazuh.py - score Wazuh default vs custom rules against gt_run.sh ground truth.

Usage (on wazuh-siem, as root):
    python3 score_wazuh.py \
        --alerts "/var/ossec/logs/alerts/alerts.json" \
        --runs ~/groundtruth/runs.jsonl \
        --out wazuh_scores.csv
Rotated alert files can be added: --alerts file1 "glob*"

STEP 1: fill in RULE_MAP below. Keys must match the 'attack' values in runs.jsonl
(asrep, kerberoast, spray, dcsync). Values = your custom rule IDs for that attack.
"""
import argparse, glob, json
import pandas as pd

# ---- EDIT THIS: custom rule IDs per attack (placeholders, replace with yours) ----
RULE_MAP = {
    "asrep":      [],            # e.g. [100510]
    "kerberoast": [],            # e.g. [100511]
    "spray":      [100515],      # confirmed
    "dcsync":     [],            # e.g. [100521]
}
CUSTOM_MIN_ID = 100500           # custom rules start here
PAD_BEFORE = pd.Timedelta(seconds=10)
PAD_AFTER = pd.Timedelta(seconds=20)   # Wazuh processing delay


def load_alerts(patterns):
    rows = []
    for pat in patterns:
        for path in glob.glob(pat):
            with open(path, errors="ignore") as f:
                for line in f:
                    try:
                        d = json.loads(line)
                        rows.append({
                            "time": d["timestamp"],
                            "rule_id": int(d["rule"]["id"]),
                            "level": int(d["rule"]["level"]),
                            "agent": d.get("agent", {}).get("name"),
                        })
                    except (json.JSONDecodeError, KeyError, ValueError):
                        continue
    df = pd.DataFrame(rows)
    df["time"] = pd.to_datetime(df["time"], utc=True, errors="coerce")
    return df.dropna(subset=["time"]).sort_values("time").reset_index(drop=True)


def load_runs(path):
    r = pd.read_json(path, lines=True)
    r["start"] = pd.to_datetime(r["start"], utc=True)
    r["end"] = pd.to_datetime(r["end"], utc=True)
    return r.sort_values("start").reset_index(drop=True)


def in_any_window(times, runs):
    mask = pd.Series(False, index=times.index)
    for _, r in runs.iterrows():
        mask |= (times >= r["start"] - PAD_BEFORE) & (times <= r["end"] + PAD_AFTER)
    return mask


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", nargs="+", required=True)
    ap.add_argument("--runs", required=True)
    ap.add_argument("--default-min-level", type=int, default=7,
                    help="min level for a built-in alert to count as a default-ruleset detection")
    ap.add_argument("--out", default="wazuh_scores.csv")
    a = ap.parse_args()

    al, runs = load_alerts(a.alerts), load_runs(a.runs)
    custom = al[al["rule_id"] >= CUSTOM_MIN_ID]
    default = al[(al["rule_id"] < CUSTOM_MIN_ID) & (al["level"] >= a.default_min_level)]

    attack_secs = sum(((r["end"] + PAD_AFTER) - (r["start"] - PAD_BEFORE)).total_seconds()
                      for _, r in runs.iterrows())
    total_secs = (al["time"].max() - al["time"].min()).total_seconds()
    benign_hours = max(total_secs - attack_secs, 1) / 3600

    results = []
    for attack, g in runs.groupby("attack"):
        ids = RULE_MAP.get(attack, [])
        target = custom[custom["rule_id"].isin(ids)]
        row = {"attack": attack, "runs": len(g)}

        # --- custom rules, run-level detection + latency ---
        det, lat = 0, []
        for _, r in g.iterrows():
            hit = target[(target["time"] >= r["start"] - PAD_BEFORE) &
                         (target["time"] <= r["end"] + PAD_AFTER)]
            if len(hit):
                det += 1
                lat.append(max((hit["time"].min() - r["start"]).total_seconds(), 0))
        row["custom_detected"] = det
        row["custom_detect_rate"] = round(det / len(g), 3)
        row["custom_median_latency_s"] = round(pd.Series(lat).median(), 1) if lat else None

        # --- custom rules, alert-level precision for this attack's rules ---
        tp = int(in_any_window(target["time"], g).sum()) if len(target) else 0
        fp = len(target) - tp
        row["custom_alerts_tp"], row["custom_alerts_fp"] = tp, fp
        row["custom_precision"] = round(tp / (tp + fp), 3) if (tp + fp) else None

        # --- default ruleset: any built-in alert >= level inside the run window ---
        ddet = 0
        for _, r in g.iterrows():
            hit = default[(default["time"] >= r["start"] - PAD_BEFORE) &
                          (default["time"] <= r["end"] + PAD_AFTER)]
            ddet += int(len(hit) > 0)
        row["default_detected"] = ddet
        row["default_detect_rate"] = round(ddet / len(g), 3)
        results.append(row)

    out = pd.DataFrame(results)
    out.to_csv(a.out, index=False)
    pd.set_option("display.width", 200)
    print(out.to_string(index=False))

    # --- false positives outside every attack window ---
    c_fp = (~in_any_window(custom["time"], runs)).sum()
    d_fp = (~in_any_window(default["time"], runs)).sum()
    print(f"\nBenign period ~ {benign_hours:.1f} h (alerts span minus attack windows)")
    print(f"Custom alerts outside attack windows : {c_fp}  ({c_fp / benign_hours:.2f}/h)")
    print(f"Default alerts (>= level {a.default_min_level}) outside windows: {d_fp}  ({d_fp / benign_hours:.2f}/h)")
    print("\nCustom alerts outside windows, by rule:")
    print(custom[~in_any_window(custom['time'], runs)]["rule_id"].value_counts().to_string())

    empty = [k for k, v in RULE_MAP.items() if not v]
    if empty:
        print(f"\nWARNING: RULE_MAP has no rule IDs for: {', '.join(empty)}")


if __name__ == "__main__":
    main()
