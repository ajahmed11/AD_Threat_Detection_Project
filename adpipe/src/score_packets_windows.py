"""score_packets_windows.py - score the packet-inspection layer on the SAME windows
the Wazuh rules and ML models were tested on (window level), so the three-way
comparison in compare_models.py is apples-to-apples.

Mirrors score_rules_windows.py exactly: a test window (host, t_start..t_end) is
"packet-detected" if ANY packet_detect.py detection (of any attack type) falls
inside the window's time span (+/- a small tolerance), regardless of host --
the capture monitors the whole network segment rather than one log source, so
host filtering (as score_rules_windows.py does for Wazuh agents) does not apply
here. Reports precision / recall / F1 / FPR and per-attack recall on the test
split, directly comparable with rules_window_scores.json and admodel/results.json.

Needs: windows_meta.parquet (produced by build_dataset.py) and one or more
packet_detect.py output CSVs (ts_epoch,detector,src_ip,target,detail).

Run (from adpipe/, same as score_rules_windows.py):
    python src/score_packets_windows.py --detections ../data/raw/detections*.csv
"""
from __future__ import annotations
import argparse
import csv
import glob
import json
import numpy as np
import pandas as pd
from sklearn.metrics import precision_recall_fscore_support
import config

TOLERANCE_S = 5  # same slack as score_rules_windows.py


def load_detections(patterns):

    paths = []

    for pat in patterns:
        paths.extend(sorted(glob.glob(pat)))

    if not paths:
        raise SystemExit(f"No detection CSVs matched {patterns}")
    times = []

    for p in paths:

        with open(p, newline="") as fh:

            for row in csv.DictReader(fh):

                try:
                    times.append(float(row["ts_epoch"]))

                except (KeyError, ValueError):
                    continue
    if not times:

        raise SystemExit(f"Detection CSVs {paths} had no usable ts_epoch rows.")

    print(f"[packets] {len(paths)} detection file(s), {len(times)} detections")

    return np.array(sorted(times))


def main():

    ap = argparse.ArgumentParser()
    ap.add_argument("--detections", nargs="+", required=True,
                    help="glob pattern(s) for packet_detect.py output CSVs")
    ap.add_argument("--tolerance", type=float, default=TOLERANCE_S)
    a = ap.parse_args()

    meta = pd.read_parquet(config.OUT_DIR / "windows_meta.parquet")
    test = meta[meta.split == "test"].reset_index(drop=True)
    times = load_detections(a.detections)

    tol = a.tolerance
    detected = np.zeros(len(test), dtype=int)

    for i in test.index:
        t0, t1 = test.at[i, "t_start"] - tol, test.at[i, "t_end"] + tol
        lo = np.searchsorted(times, t0, side="left")
        hi = np.searchsorted(times, t1, side="right")

        if hi > lo:
            detected[i] = 1

    y = test["label"].to_numpy()
    p, r, f1, _ = precision_recall_fscore_support(y, detected, average="binary", zero_division=0)
    tn = int(((detected == 0) & (y == 0)).sum())
    fp = int(((detected == 1) & (y == 0)).sum())
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    print("\n===== PACKET INSPECTION @ WINDOW LEVEL (test split) =====")

    print(f"windows: {len(test)}  (attack {int(y.sum())} / benign {int((y == 0).sum())})")

    print(f"precision {p:.3f} | recall {r:.3f} | F1 {f1:.3f} | FPR {fpr:.3f}")

    print("\nper-attack recall:")

    for atk in sorted(set(test["attack_type"]) - {"benign"}):
        mm = test["attack_type"] == atk

        print(f"  {atk:12s} {detected[mm].mean():.3f}  (n={int(mm.sum())})")

    out = {"windows": int(len(test)), "attack_windows": int(y.sum()),
           "precision": round(p, 4), "recall": round(r, 4), "f1": round(f1, 4),
           "fpr": round(fpr, 4),
           "per_attack_recall": {atk: round(float(detected[test.attack_type == atk].mean()), 4)
                                  for atk in sorted(set(test.attack_type) - {"benign"})}}
    out_path = config.OUT_DIR / "packets_window_scores.json"
    out_path.write_text(json.dumps(out, indent=2))

    print(f"\nwrote {out_path}")

    print("Compare directly with rules_window_scores.json and admodel/results.json "
          "(same test windows).")


if __name__ == "__main__":
    main()
