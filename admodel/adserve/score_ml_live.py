#!/usr/bin/env python3
"""Score the live ML alerts (adserve) against the Kali ground-truth runs.

every run: will be detected if an ML alert's window-end time falls in [start - pad_before, end + pad_after].
Reports per-attack detection rate, median time from run start to first alert (s), and
alerts that fall outside every run (candidate false positives).

    python3 score_ml_live.py --anoms /var/ossec/logs/ml/anomalies.json --runs runs.jsonl --from "2026-11-24T20:00:00" --out ml_live_scores.csv

--from/--to (optional, same clock as the logs) restrict to a session so earlier days are ignored.
Standard library only.
"""

from __future__ import annotations
import argparse
import csv
import json
import re
import statistics
from collections import defaultdict
from datetime import datetime, timedelta, timezone


def parse(t: str) -> datetime:

    t = t.strip()
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    t = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", t)
    d = datetime.fromisoformat(t)
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def load_jsonl(path):

    out = []
    for line in open(path, encoding="utf-8", errors="ignore"):
        line = line.replace("\x00", "").strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def main() -> int:

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--anoms", required=True)
    ap.add_argument("--runs", required=True)
    ap.add_argument("--pad-before", type=float, default=10)
    ap.add_argument("--pad-after", type=float, default=30)
    ap.add_argument("--from", dest="t0")
    ap.add_argument("--to", dest="t1")
    ap.add_argument("--out", default="ml_live_scores.csv")
    a = ap.parse_args()

    alerts = [x for x in load_jsonl(a.anoms) if "ml_window_end" in x]
    runs = [r for r in load_jsonl(a.runs) if r.get("attack") not in ("TEST",)]
    lo = parse(a.t0) if a.t0 else None
    hi = parse(a.t1) if a.t1 else None

    for x in alerts:
        x["_t"] = parse(x["ml_window_end"])

    for r in runs:
        r["_s"], r["_e"] = parse(r["start"]), parse(r["end"])

    if lo:
        alerts = [x for x in alerts if x["_t"] >= lo]
        runs = [r for r in runs if r["_s"] >= lo]

    if hi:
        alerts = [x for x in alerts if x["_t"] <= hi]
        runs = [r for r in runs if r["_e"] <= hi]

    pb, pa = timedelta(seconds=a.pad_before), timedelta(seconds=a.pad_after)
    used = set()
    tot, det, lat = defaultdict(int), defaultdict(int), defaultdict(list)
    rows = []

    for r in runs:
        hits = [x for x in alerts if r["_s"] - pb <= x["_t"] <= r["_e"] + pa]
        tot[r["attack"]] += 1
        first = min((x["_t"] for x in hits), default=None)

        if hits:
            det[r["attack"]] += 1
            lat[r["attack"]].append(max(0.0, (first - r["_s"]).total_seconds()))
            used.update(id(x) for x in hits)
        rows.append({"run_id": r.get("run_id"), "attack": r["attack"], "start": r["start"],
                     "detected": int(bool(hits)), "n_alerts": len(hits),
                     "first_alert_s": round((first - r["_s"]).total_seconds(), 1) if first else ""})
    outside = [x for x in alerts if id(x) not in used]

    print(f"runs={len(runs)}  alerts={len(alerts)}  (in-run={len(alerts)-len(outside)}, outside={len(outside)})")
    print(f"{'attack':12} {'detected':>9} {'rate':>6} {'median first-alert (s)':>24}")

    for k in sorted(tot):
        med = f"{statistics.median(lat[k]):.1f}" if lat[k] else "-"
        print(f"{k:12} {det[k]:>4}/{tot[k]:<4} {det[k]/tot[k]:>6.2f} {med:>24}")
    allr = sum(tot.values())

    if allr:
        print(f"{'ALL':12} {sum(det.values()):>4}/{allr:<4} {sum(det.values())/allr:>6.2f}")

    if outside:
        print("\nalerts outside any run (review: benign events vs missed run windows):")


        from collections import Counter
        c = Counter((x.get("ml_host"), x.get("ml_top_key")) for x in outside)

        for (h, k), n in c.most_common(12):
            print(f"  {n:3d}  {h}  {k}")

    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else ["run_id"])
        w.writeheader(); w.writerows(rows)


    print(f"\nper-run results -> {a.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
