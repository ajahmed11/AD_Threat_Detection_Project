#!/usr/bin/env python3
"""Run-level fusion: combine Wazuh custom rules + packet inspection into
any-of / majority-vote decisions, scored per run_id against runs.jsonl.

Scope note (see score_wazuh_runs.py docstring for the full reasoning):
this is RUN-LEVEL fusion, not window-level. Window-level is reserved for
the ML-vs-rules comparison in compare_models.py, which already has a
valid shared test split. Packet captures (Nov 22-23) don't overlap that
split's dates (Nov 9), so run-level -- scored the same way score_packets.py
already scores packets -- is the only level at which Wazuh and packets are
genuinely comparable, and the only level this script fuses at.

ML is reported alongside for context (its own window-level per-attack
recall from results.json) but is NOT fused in -- it has no run-level,
same-day score to fuse with these two without re-running inference on
the Nov 22-23 logs, which is out of scope here.

Two ways to supply Wazuh's side, in priority order:
  1. --wazuh-runs wazuh_runs.csv   (from score_wazuh_runs.py; real per-run_id
     flags for the SAME runs.jsonl used for packets -- true fusion)
  2. --wazuh-baseline              (no per-run file available; falls back to
     applying the Nov-14 aggregate recall rate as each run's flag probability
     is NOT done -- instead this mode only reports the two aggregate rates
     side by side and refuses to fuse, since OR/AND of a rate is not a result)

Usage:
  python fuse.py --runs runs.jsonl --packets detections3.csv --wazuh-runs wazuh_runs.csv -o fusion_runs.csv
"""
import argparse
import csv
import json
import sys
from datetime import datetime

PAD = 5.0
ATTACK_MAP = {"asrep": "asrep_roast", "kerberoast": "kerberoast",
              "spray": "spray", "dcsync": "dcsync"}

# Nov-14 Wazuh run-level baseline (aggregate only -- different attack runs,
# different day; kept here ONLY for the side-by-side reference table, never
# used as a per-run flag).
WAZUH_NOV14_BASELINE = {
    "asrep":      {"recall": 0.643, "precision": 0.64},
    "kerberoast": {"recall": 0.882, "precision": 1.00},
    "spray":      {"recall": 0.450, "precision": 0.47},
    "dcsync":     {"recall": 0.621, "precision": 0.60},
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


def join_packet_detections(detections_csv, runs, pad=PAD):
    dets = []
    with open(detections_csv, newline="") as fh:
        for row in csv.DictReader(fh):
            dets.append((float(row["ts_epoch"]), row["detector"]))

    flags = {}
    for run_id, r in runs.items():
        det_name = ATTACK_MAP.get(r["attack"])
        hit = any(name == det_name and r["start"] - pad <= ts <= r["end"] + pad
                  for ts, name in dets) if det_name else False
        flags[run_id] = int(hit)
    return flags


def load_wazuh_runs(path):
    flags = {}
    with open(path, newline="") as fh:
        for row in csv.DictReader(fh):
            flags[row["run_id"]] = int(row["wazuh_flag"])
    return flags


def metrics(preds, labels, run_ids):
    tp = fp = fn = tn = 0
    for r in run_ids:
        pred, actual = bool(preds[r]), bool(labels[r])
        tp += pred and actual
        fp += pred and not actual
        fn += (not pred) and actual
        tn += (not pred) and not actual
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": prec, "recall": rec, "f1": f1, "fpr": fpr}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", required=True, help="ground-truth runs.jsonl (Nov 22-23 packet-validation runs)")
    ap.add_argument("--packets", required=True, help="packet_detect.py detections CSV")
    ap.add_argument("--wazuh-runs", help="score_wazuh_runs.py output (real per-run_id flags)")
    ap.add_argument("--pad", type=float, default=PAD)
    ap.add_argument("-o", "--out", default="fusion_runs.csv")
    a = ap.parse_args()

    all_runs = load_runs(a.runs)

    # Scope to the packet-capture's OWN time span (+/- 60s), same windowing
    # score_packets.py applies -- the capture file is a short recording
    # session, much narrower than the full Wazuh alert log, so this is the
    # limiting factor for which runs both sources can be jointly scored on.
    with open(a.packets, newline="") as fh:
        det_ts = [float(row["ts_epoch"]) for row in csv.DictReader(fh)]
    d_min, d_max = min(det_ts), max(det_ts)
    runs = {rid: r for rid, r in all_runs.items()
            if d_min - 60 <= r["start"] <= d_max + 60}
    print(f"packet capture span: {datetime.fromtimestamp(d_min).isoformat()} -> "
          f"{datetime.fromtimestamp(d_max).isoformat()} ({len(runs)} runs in window, "
          f"of {len(all_runs)} total in runs.jsonl)", file=sys.stderr)

    run_ids = list(runs.keys())
    labels = {rid: 1 for rid in run_ids}  # every logged run is an attack by definition

    packet_flags = join_packet_detections(a.packets, runs, a.pad)

    if a.wazuh_runs:
        wazuh_flags = load_wazuh_runs(a.wazuh_runs)
        missing = [r for r in run_ids if r not in wazuh_flags]
        if missing:
            print(f"WARNING: {len(missing)} run_ids in runs.jsonl have no wazuh_runs.csv row "
                  f"(treating as not-flagged): {missing[:5]}{'...' if len(missing) > 5 else ''}",
                  file=sys.stderr)
        wazuh_flags = {rid: wazuh_flags.get(rid, 0) for rid in run_ids}
    else:
        print("No --wazuh-runs file supplied: cannot fuse per-run, only packet-layer "
              "run-level results are available. Run score_wazuh_runs.py against the "
              "Wazuh alert archive for the SAME Nov 22-23 window first, then pass "
              "--wazuh-runs wazuh_runs.csv to get a real fused result.\n", file=sys.stderr)
        print("Reference only -- Nov-14 Wazuh baseline (different attack runs, not fused):",
              file=sys.stderr)
        for attack, v in WAZUH_NOV14_BASELINE.items():
            print(f"  {attack:<12} recall={v['recall']*100:.1f}%  precision={v['precision']*100:.0f}%",
                  file=sys.stderr)
        wazuh_flags = {rid: 0 for rid in run_ids}  # placeholder so the script still runs
        print("\n(wazuh column below is all-zero placeholder -- do not report fused "
              "numbers from this run; supply --wazuh-runs for a real result)\n", file=sys.stderr)

    rows = []
    for rid in run_ids:
        w = int(wazuh_flags.get(rid, 0))
        p = int(packet_flags.get(rid, 0))
        votes = w + p
        rows.append({
            "run_id": rid, "attack": runs[rid]["attack"],
            "wazuh": w, "packet": p,
            "any_of": int(votes >= 1),
            "both": int(votes >= 2),
            "label": labels[rid],
        })

    with open(a.out, "w", newline="") as fh:
        wtr = csv.DictWriter(fh, fieldnames=list(rows[0].keys()) if rows else
                              ["run_id", "attack", "wazuh", "packet", "any_of", "both", "label"])
        wtr.writeheader()
        wtr.writerows(rows)

    print(f"\n{'method':<10} {'P':>6} {'R':>6} {'F1':>6} {'FPR':>6}   (tp/fp/fn)")
    for method in ("wazuh", "packet", "any_of", "both"):
        preds = {r["run_id"]: r[method] for r in rows}
        m = metrics(preds, labels, run_ids)
        print(f"{method:<10} {m['precision']:>6.2f} {m['recall']:>6.2f} {m['f1']:>6.2f} {m['fpr']:>6.2f}"
              f"   ({m['tp']}/{m['fp']}/{m['fn']})")

    print("\nPer-attack recall (any_of):")
    by_attack = {}
    for r in rows:
        d = by_attack.setdefault(r["attack"], [0, 0])
        d[1] += 1
        d[0] += r["any_of"]
    for attack, (h, t) in sorted(by_attack.items()):
        print(f"  {attack:<12} {h}/{t}  ({h/t*100:.1f}%)")


if __name__ == "__main__":
    main()
