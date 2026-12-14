#!/usr/bin/env python3
"""score_wazuh.py - score Wazuh default vs custom rules against gt_run.sh ground truth."""
import argparse, glob, gzip, io, json
import pandas as pd

RULE_MAP = {
    "asrep":      [100510],
    "kerberoast": [100511, 100512],
    "spray":      [100515],
    "dcsync":     [100514],
}
CUSTOM_MIN_ID = 100500
PAD_BEFORE = pd.Timedelta(seconds=10)
PAD_AFTER  = pd.Timedelta(seconds=20)


def _open_any(path):
    if path.endswith(".gz"):
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="ignore")
    return open(path, encoding="utf-8", errors="ignore")


def load_alerts(patterns):
    rows, nfiles = [], 0
    for pat in patterns:
        for path in sorted(glob.glob(pat)):
            nfiles += 1
            with _open_any(path) as f:
                for line in f:
                    line = line.replace("\x00", "").strip()
                    if not line:
                        continue
                    try:
                        d = json.loads(line)
                        rows.append({
                            "time": d["timestamp"],
                            "rule_id": int(d["rule"]["id"]),
                            "level": int(d["rule"]["level"]),
                            "agent": d.get("agent", {}).get("name"),
                        })
                    except (json.JSONDecodeError, KeyError, ValueError, TypeError):
                        continue
    df = pd.DataFrame(rows)
    if df.empty:
        raise SystemExit(f"No alerts parsed from {patterns} ({nfiles} files).")
    df["time"] = pd.to_datetime(df["time"], utc=True, errors="coerce")
    df = df.dropna(subset=["time"]).sort_values("time").reset_index(drop=True)
    print(f"[load_alerts] {nfiles} files, {len(df)} alerts, span {df['time'].min()} .. {df['time'].max()}")
    return df


def load_runs(path):
    r = pd.read_json(path, lines=True)
    r = r[r["attack"].str.lower() != "test"].copy()   # drop TEST rows
    r["start"] = pd.to_datetime(r["start"], utc=True)
    r["end"]   = pd.to_datetime(r["end"], utc=True)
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
    ap.add_argument("--default-min-level", type=int, default=7)
    ap.add_argument("--out", default="wazuh_scores.csv")
    a = ap.parse_args()

    al, runs = load_alerts(a.alerts), load_runs(a.runs)
    custom  = al[al["rule_id"] >= CUSTOM_MIN_ID]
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
        tp = int(in_any_window(target["time"], g).sum()) if len(target) else 0
        fp = len(target) - tp
        row["custom_alerts_tp"], row["custom_alerts_fp"] = tp, fp
        row["custom_precision"] = round(tp / (tp + fp), 3) if (tp + fp) else None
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

    c_fp = (~in_any_window(custom["time"], runs)).sum()
    d_fp = (~in_any_window(default["time"], runs)).sum()
    print(f"\nBenign period ~ {benign_hours:.1f} h")
    print(f"Custom alerts outside windows : {c_fp}  ({c_fp / benign_hours:.2f}/h)")
    print(f"Default alerts (>= L{a.default_min_level}) outside windows: {d_fp}  ({d_fp / benign_hours:.2f}/h)")


if __name__ == "__main__":
    main()
