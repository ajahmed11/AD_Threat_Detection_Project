#!/usr/bin/env python3
"""Run-level scoring of packet_detect.py output against ground-truth runs.jsonl.

Usage:
    python score_packets.py detections3.csv runs.jsonl

A run counts as detected if any detection of the matching type falls inside
[run.start - PAD, run.end + PAD]. Only considers ground-truth runs whose
start/end fall within the detections file's own timestamp span, so you can
score one capture file against a larger shared runs.jsonl without manually
filtering by note/tag.
"""
import argparse
import csv
import json
from datetime import datetime

PAD = 5.0  # seconds, same padding used for the Wazuh baseline scoring
ATTACK_MAP = {"asrep": "asrep_roast", "kerberoast": "kerberoast",
              "spray": "spray", "dcsync": "dcsync"}


def iso_to_epoch(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def load_detections(path):
    with open(path, newline="") as fh:
        return [(float(r["ts_epoch"]), r["detector"]) for r in csv.DictReader(fh)]


def load_runs(path, window):
    runs = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            s, e = iso_to_epoch(d["start"]), iso_to_epoch(d["end"])
            if window and not (window[0] - 60 <= s <= window[1] + 60):
                continue
            runs.append({"attack": d["attack"], "start": s, "end": e,
                         "note": d.get("note", ""), "run_id": d.get("run_id", "")})
    return runs


def score(detections, runs):
    per_attack = {}
    for r in runs:
        det_name = ATTACK_MAP.get(r["attack"])
        if det_name is None:
            continue
        hit = any(name == det_name and r["start"] - PAD <= ts <= r["end"] + PAD
                  for ts, name in detections)
        s = per_attack.setdefault(r["attack"], {"tp": 0, "total": 0, "misses": []})
        s["total"] += 1
        if hit:
            s["tp"] += 1
        else:
            s["misses"].append(r["run_id"])

    fp = {}
    for ts, name in detections:
        matched = any(ATTACK_MAP.get(r["attack"]) == name and
                      r["start"] - PAD <= ts <= r["end"] + PAD for r in runs)
        if not matched:
            fp[name] = fp.get(name, 0) + 1
    return per_attack, fp


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("detections")
    ap.add_argument("runs")
    a = ap.parse_args()

    dets = load_detections(a.detections)
    ts_list = [t for t, _ in dets]
    window = (min(ts_list), max(ts_list)) if ts_list else None
    runs = load_runs(a.runs, window)

    per_attack, fp = score(dets, runs)

    print(f"{'attack':<12}{'detected':<10}{'total':<8}{'recall':<10}")
    for k, v in sorted(per_attack.items()):
        rec = v["tp"] / v["total"] if v["total"] else 0.0
        print(f"{k:<12}{v['tp']:<10}{v['total']:<8}{rec:.1%}")
        if v["misses"]:
            print(f"  missed run_ids: {', '.join(v['misses'])}")

    print("\nFalse positives (detections matching no ground-truth run in window):")
    if fp:
        for k, v in sorted(fp.items()):
            print(f"  {k}: {v}")
    else:
        print("  none")


if __name__ == "__main__":
    main()
