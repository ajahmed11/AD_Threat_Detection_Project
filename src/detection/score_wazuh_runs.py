#!/usr/bin/env python3
"""Run-level Wazuh custom-rule scoring, mirroring score_packets.py's matching
logic exactly, so Wazuh and packet-inspection results can be fused per
run_id instead of only compared as separate aggregate rates.

Why this exists instead of reusing score_rules_windows.py:
score_rules_windows.py is window-level and restricted to the ML test split
(Nov 9). The packet-layer validation runs were captured Nov 22-23, 13 days
later -- there is no overlap, so window-level fusion across all three
sources is not possible (see packets_window_scores.json: 0/0/0/0).
Static rule logic has no train/val/test leakage concern, so it is valid to
score Wazuh at run level against the SAME runs.jsonl used for packets,
using the SAME 5s-pad matching as score_packets.py. That gives two sources
with genuinely joint, per-run_id results -- real fusion, not just two
side-by-side numbers.

Input: raw Wazuh alert files (same format score_rules_windows.py reads):
  <alerts_root>/2026/<Mon>/ossec-alerts-*.json[.gz]   (one JSON object per line)
Or, with --slim, a pre-flattened jsonl with just {"timestamp","rule_id","agent"}
per line (e.g. produced via `jq -c '{timestamp,rule_id:(.rule.id|tonumber),agent:.agent.name}'`).

Usage:
  python score_wazuh_runs.py --alerts /path/to/alerts/2026 --runs runs.jsonl -o wazuh_runs.csv
  python score_wazuh_runs.py --slim ossec-alerts-22_slim.jsonl --runs runs.jsonl -o wazuh_runs.csv
"""
import argparse
import glob
import gzip
import json
import sys
from datetime import datetime, timezone

PAD = 5.0
MIN_CUSTOM_RULE_ID = 100500

# Which rule(s) genuinely identify each attack type, vs. "any custom rule
# fired nearby" (which conflates coincidental overlap from a DIFFERENT
# attack run executed moments earlier/later in the same back-to-back batch).
# See project local_rules.xml: 100510 AS-REP (4768 preauth=0), 100511/100512
# Kerberoasting (4769 RC4), 100513/100515 spray (4625 freq), 100514 DCSync
# (4662 replication GUIDs).
OWN_RULE = {
    "asrep": {100510},
    "kerberoast": {100511, 100512},
    "spray": {100513, 100515},
    "dcsync": {100514},
}


def iso_to_epoch(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def load_runs(path):
    runs = {}
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            runs[d["run_id"]] = {
                "attack": d["attack"],
                "start": iso_to_epoch(d["start"]),
                "end": iso_to_epoch(d["end"]),
            }
    return runs


def iter_alert_lines(alerts_root):
    pattern = f"{alerts_root}/**/ossec-alerts-*.json*"
    files = sorted(glob.glob(pattern, recursive=True))
    if not files:
        print(f"WARNING: no alert files matched {pattern}", file=sys.stderr)
    for path in files:
        opener = gzip.open if path.endswith(".gz") else open
        try:
            with opener(path, "rt", errors="ignore") as fh:
                for line in fh:
                    line = line.replace("\x00", "").strip()
                    if line:
                        yield line
        except OSError as e:
            print(f"WARNING: could not read {path}: {e}", file=sys.stderr)


def load_slim_alerts(slim_path, t_min=None, t_max=None):
    """Load a pre-flattened {"timestamp","rule_id","agent"} jsonl file."""
    out = []
    n_seen = n_custom = 0
    with open(slim_path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            n_seen += 1
            d = json.loads(line)
            rule_id = d.get("rule_id")
            try:
                rule_id = int(rule_id)
            except (TypeError, ValueError):
                continue
            if rule_id < MIN_CUSTOM_RULE_ID:
                continue
            try:
                ts = iso_to_epoch(d["timestamp"])
            except (KeyError, ValueError):
                continue
            if t_min is not None and not (t_min - 3600 <= ts <= t_max + 3600):
                continue
            n_custom += 1
            out.append((ts, rule_id, d.get("agent", "")))
    print(f"slim alerts: {n_seen} lines, {n_custom} custom-rule (>=100500)", file=sys.stderr)
    return out


def load_custom_alerts(alerts_root, t_min=None, t_max=None):
    """Return list of (epoch_ts, rule_id, agent_name) for rule.id >= 100500,
    optionally restricted to [t_min, t_max] to skip-parse-cost on huge archives."""
    out = []
    n_seen = n_parsed = n_custom = 0
    for line in iter_alert_lines(alerts_root):
        n_seen += 1
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        n_parsed += 1
        rule_id = d.get("rule", {}).get("id")
        try:
            rule_id = int(rule_id)
        except (TypeError, ValueError):
            continue
        if rule_id < MIN_CUSTOM_RULE_ID:
            continue
        ts_raw = d.get("timestamp")
        if not ts_raw:
            continue
        try:
            ts = iso_to_epoch(ts_raw)
        except ValueError:
            continue
        if t_min is not None and not (t_min - 3600 <= ts <= t_max + 3600):
            continue
        agent = d.get("agent", {}).get("name", "")
        n_custom += 1
        out.append((ts, rule_id, agent))
    print(f"alerts: {n_seen} lines, {n_parsed} parsed JSON, {n_custom} custom-rule (>=100500)",
          file=sys.stderr)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", help="root dir containing YYYY/Mon/ossec-alerts-*.json(.gz)")
    ap.add_argument("--slim", help="pre-flattened {timestamp,rule_id,agent} jsonl file (alternative to --alerts)")
    ap.add_argument("--runs", required=True, help="ground-truth runs.jsonl")
    ap.add_argument("--pad", type=float, default=PAD)
    ap.add_argument("-o", "--out", default="wazuh_runs.csv")
    a = ap.parse_args()
    if not a.alerts and not a.slim:
        print("Need either --alerts or --slim", file=sys.stderr)
        sys.exit(1)

    all_runs = load_runs(a.runs)
    if not all_runs:
        print("No runs loaded -- check --runs path", file=sys.stderr)
        sys.exit(1)
    print(f"runs.jsonl: {len(all_runs)} total runs loaded", file=sys.stderr)

    # First pass: load alerts with no time filter, to discover the alert
    # file's OWN time span (we don't know it yet -- ground truth may span
    # a much wider date range than any one alert file, same issue the
    # window-level scorer hit with the Nov-9 vs Nov-22 mismatch).
    if a.slim:
        alerts = load_slim_alerts(a.slim)
    else:
        alerts = load_custom_alerts(a.alerts)
    if not alerts:
        print("No custom-rule alerts found at all -- check the --alerts/--slim path.",
              file=sys.stderr)
        sys.exit(1)

    a_min = min(ts for ts, _, _ in alerts)
    a_max = max(ts for ts, _, _ in alerts)
    print(f"alerts span: {datetime.fromtimestamp(a_min, tz=timezone.utc)} "
          f"-> {datetime.fromtimestamp(a_max, tz=timezone.utc)}", file=sys.stderr)

    # Restrict ground truth to runs whose start falls within the alert
    # file's own span (+/- 60s), mirroring score_packets.py's windowing so
    # Wazuh and packets are scored against the exact same run subset.
    runs = {rid: r for rid, r in all_runs.items()
            if a_min - 60 <= r["start"] <= a_max + 60}
    print(f"runs in alert window: {len(runs)} (of {len(all_runs)} total)", file=sys.stderr)
    if not runs:
        print("No runs fall inside the alert file's time span -- nothing to score.",
              file=sys.stderr)
        sys.exit(1)

    rows = []
    hit = total = fp_count = 0
    for run_id, r in sorted(runs.items(), key=lambda kv: kv[1]["start"]):
        matches = [(ts, rid) for ts, rid, _ in alerts
                   if r["start"] - a.pad <= ts <= r["end"] + a.pad]
        own = OWN_RULE.get(r["attack"])
        own_matches = [m for m in matches if own is None or m[1] in own]
        # wazuh_flag = genuine, attack-correct detection (own rule fired in
        # window). any_flag = the old "any custom rule nearby" logic, kept
        # only so the gap between the two is visible, not to be reported as
        # a detection rate on its own -- it also credits an unrelated
        # attack's alert that happened to fire in the same padded window.
        flag = int(bool(own_matches))
        any_flag = int(bool(matches))
        total += 1
        hit += flag
        rows.append({
            "run_id": run_id, "attack": r["attack"], "wazuh_flag": flag,
            "any_rule_flag": any_flag,
            "n_alerts": len(own_matches),
            "rule_ids": "|".join(str(m[1]) for m in own_matches[:5]) or
                        ("spurious:" + "|".join(str(m[1]) for m in matches[:5]) if matches else ""),
        })

    # false positives: custom alerts that fall inside NO run's padded window
    run_windows = [(r["start"] - a.pad, r["end"] + a.pad) for r in runs.values()]
    fp_count = sum(1 for ts, _, _ in alerts
                   if not any(lo <= ts <= hi for lo, hi in run_windows))

    with open(a.out, "w", newline="") as fh:
        import csv
        wtr = csv.DictWriter(fh, fieldnames=["run_id", "attack", "wazuh_flag", "any_rule_flag", "n_alerts", "rule_ids"])
        wtr.writeheader()
        wtr.writerows(rows)

    print(f"\nWrote {a.out}: {hit}/{total} runs flagged by a custom Wazuh rule "
          f"(5s pad), {fp_count} custom alerts matched no run.", file=sys.stderr)
    by_attack = {}
    for row in rows:
        d = by_attack.setdefault(row["attack"], [0, 0])
        d[0] += row["wazuh_flag"]
        d[1] += 1
    for attack, (h, t) in sorted(by_attack.items()):
        print(f"  {attack:<12} {h}/{t}  ({h/t*100:.1f}%)", file=sys.stderr)


if __name__ == "__main__":
    main()
