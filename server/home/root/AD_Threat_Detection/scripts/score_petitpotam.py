#!/usr/bin/env python3
"""Attempt-level case study: score PetitPotam runs against all three detection sources.

Not a recall percentage (too few runs for that) - this prints per-run evidence so you can
discuss it qualitatively in the report: coercion succeeds, SIEM/packet/ML detection status
for each source, individually.

Run on the manager or the laptop, wherever you have all three inputs. Any input you don't
have yet is skipped with a note - run again once you do.

    python3 score_petitpotam.py --runs runs.jsonl \
        --alerts alerts.json --packets packet_detections.jsonl --anoms anomalies.json \
        --pad-before 5 --pad-after 30
"""
from __future__ import annotations
import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path


def parse_ts(s: str) -> datetime:
    s = s.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        # fall back for odd fractional-second lengths / numeric offsets like +0000
        import re
        s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
        s = re.sub(r"\.(\d{6})\d+", r".\1", s)
        return datetime.fromisoformat(s)


def load_jsonl(path: Path):
    if not path or not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def load_json_or_jsonl(path: Path):
    if not path or not path.exists():
        return []
    txt = path.read_text(encoding="utf-8", errors="replace")
    try:
        obj = json.loads(txt)
        return obj if isinstance(obj, list) else [obj]
    except json.JSONDecodeError:
        return load_jsonl(path)


def in_window(ts: datetime, start: datetime, end: datetime) -> bool:
    return start <= ts <= end


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--runs", required=True, help="runs.jsonl (ground truth)")
    ap.add_argument("--alerts", help="Wazuh alerts.json (rule hits)")
    ap.add_argument("--packets", help="packet detector output (jsonl)")
    ap.add_argument("--anoms", help="ML anomalies.json from adserve")
    ap.add_argument("--pad-before", type=float, default=5.0)
    ap.add_argument("--pad-after", type=float, default=30.0)
    a = ap.parse_args()

    runs = [r for r in load_jsonl(Path(a.runs)) if r.get("attack", "").lower() == "petitpotam"]
    if not runs:
        print("No petitpotam runs found in", a.runs)
        print("Make sure gt_run.sh was invoked with attack=petitpotam.")
        return 1

    alerts = load_json_or_jsonl(Path(a.alerts)) if a.alerts else []
    packets = load_json_or_jsonl(Path(a.packets)) if a.packets else []
    anoms = load_json_or_jsonl(Path(a.anoms)) if a.anoms else []

    print(f"petitpotam runs found: {len(runs)}")
    print(f"inputs loaded: alerts={len(alerts)} packets={len(packets)} ml_anomalies={len(anoms)}\n")

    for r in runs:
        rid = r.get("run_id", "?")
        start = parse_ts(r["start"]) - timedelta(seconds=a.pad_before)
        end = parse_ts(r["end"]) + timedelta(seconds=a.pad_after)
        print(f"=== {rid}  [{r['start']} .. {r['end']}]  account={r.get('account')} ===")

        rule_hits = []
        for al in alerts:
            ts_field = al.get("timestamp") or al.get("@timestamp") or al.get("time")
            rid_ = None
            try:
                rid_ = int(al.get("rule", {}).get("id")) if isinstance(al.get("rule"), dict) else None
            except (TypeError, ValueError):
                pass
            if not ts_field:
                continue
            try:
                ts = parse_ts(ts_field)
            except ValueError:
                continue
            if in_window(ts, start, end) and (rid_ == 100526 or "petitpotam" in json.dumps(al).lower()):
                rule_hits.append((ts_field, rid_, al.get("rule", {}).get("description")))

        pkt_hits = []
        for p in packets:
            ts_field = p.get("timestamp") or p.get("time")
            if not ts_field:
                continue
            try:
                ts = parse_ts(ts_field)
            except ValueError:
                continue
            if in_window(ts, start, end):
                pkt_hits.append((ts_field, p.get("detection") or p.get("type") or p))

        ml_hits = []
        for m in anoms:
            # adserve's live alert schema (service.py) stamps the window end as
            # "ml_window_end", not "timestamp"/"time" - those two never appear on a
            # real alert, so matching only against them silently drops every hit.
            ts_field = m.get("ml_window_end") or m.get("ml_event_time") or m.get("timestamp") or m.get("time")
            if not ts_field:
                continue
            try:
                ts = parse_ts(ts_field)
            except ValueError:
                continue
            if in_window(ts, start, end):
                ml_hits.append((ts_field, m.get("ml_score") or m.get("score"), m.get("ml_host") or m.get("host")))

        print(f"  Wazuh rule 100526 / petitpotam text match : {len(rule_hits)} hit(s)" if a.alerts else
              "  Wazuh: skipped (no --alerts given)")
        for ts_, rid_, desc in rule_hits[:5]:
            print(f"      {ts_}  rule={rid_}  {desc}")

        print(f"  Packet detector                           : {len(pkt_hits)} hit(s)" if a.packets else
              "  Packets: skipped (no --packets given)")
        for ts_, d in pkt_hits[:5]:
            print(f"      {ts_}  {d}")

        print(f"  Live ML (rule 100600 / adserve)           : {len(ml_hits)} hit(s)" if a.anoms else
              "  ML: skipped (no --anoms given)")
        for ts_, score, host in ml_hits[:5]:
            print(f"      {ts_}  score={score}  host={host}")
        print()

    print("Interpretation note for the report: this is a small, attempt-level case study")
    print("(coercion succeeds every run; SMB relay is blocked by signing enforcement),")
    print("not a recall figure. Report raw hit/no-hit per run and per source.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

