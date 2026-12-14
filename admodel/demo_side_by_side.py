#!/usr/bin/env python3
"""Viva demo: rule-based alerts and ML anomaly alerts on one live timeline.

Tails the Wazuh alerts.json on the manager. Custom rule alerts (100510-100525) and ML
alerts (rule 100600, produced by adserve) are printed together; an ML alert is marked
CORROBORATED when a custom rule alert on the same host fired within --window seconds.
Standard library only.

    sudo python3 demo_side_by_side.py                       # live
    sudo python3 demo_side_by_side.py --replay alerts.json   # offline
"""
from __future__ import annotations
import argparse
import json
import os
import time
from collections import deque
from datetime import datetime
from pathlib import Path

RULE_NAMES = {
    100510: "AS-REP roasting", 100511: "Kerberoast (RC4 TGS)", 100512: "Kerberoast burst",
    100514: "DCSync", 100515: "Password spray", 100520: "Zerologon", 100521: "PrintNightmare",
    100523: "noPac", 100525: "PetitPotam",
}
ML_RULE = 100600

C = {"rule": "\033[92m", "ml": "\033[95m", "ok": "\033[96m", "end": "\033[0m"}


def ts(a: dict) -> float:

    try:

        return datetime.fromisoformat(a["timestamp"]).timestamp()

    except Exception:

        return time.time()


def follow(path: Path):

    f, ino = None, None

    while True:

        try:
            st = os.stat(path)

            if f is None or st.st_ino != ino or st.st_size < f.tell():
                f = open(path, encoding="utf-8", errors="ignore")
                ino = st.st_ino
                f.seek(0, os.SEEK_END)
            line = f.readline()

            if line:
                yield line

            else:
                time.sleep(0.2)

        except FileNotFoundError:
            time.sleep(1)


def main() -> int:

    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", type=Path, default=Path("/var/ossec/logs/alerts/alerts.json"))
    ap.add_argument("--replay", type=Path)
    ap.add_argument("--window", type=float, default=30.0, help="corroboration window (s)")
    a = ap.parse_args()
    src = open(a.replay, encoding="utf-8", errors="ignore") if a.replay else follow(a.alerts)
    recent: deque = deque(maxlen=200)          # (time, host, rule_id)
    n_rule = n_ml = n_corr = 0

    print(f"{'TIME':8}  {'SRC':5} {'ID':6} {'HOST':10} DETAIL")

    for line in src:

        try:

            al = json.loads(line.replace("\x00", ""))

        except json.JSONDecodeError:

            continue

        rid = int(al.get("rule", {}).get("id", 0) or 0)
        host = al.get("agent", {}).get("name", "?")
        t = ts(al)
        hms = datetime.fromtimestamp(t).strftime("%H:%M:%S")
        d = al.get("data", {})

        if rid in RULE_NAMES:
            n_rule += 1
            recent.append((t, host, rid))
            ed = (d.get("win") or {}).get("eventdata", {})
            who = ed.get("targetUserName") or ed.get("subjectUserName") or ""
            print(f"{C['rule']}{hms}  RULE  {rid:<6} {host:10} {RULE_NAMES[rid]} {who}{C['end']}")

        elif rid == ML_RULE:

            n_ml += 1
            h = d.get("ml_host", host)
            hit = [r for (rt, rh, r) in recent if rh == h and abs(t - rt) <= a.window]
            tag = f" {C['ok']}CORROBORATED by rule {sorted(set(hit))}{C['end']}" if hit else " (ML only)"
            n_corr += bool(hit)

            print(f"{C['ml']}{hms}  ML    {rid:<6} {h:10} {d.get('ml_model')} score "
                  f"{d.get('ml_score')} >= {d.get('ml_threshold')} key {d.get('ml_top_key')} "
                  f"user {d.get('ml_user')} {d.get('ml_latency_ms')} ms{C['end']}{tag}", flush=True)

    print(f"\nrule alerts={n_rule}  ml alerts={n_ml}  ml corroborated={n_corr}")

    return 0


if __name__ == "__main__":

    try:
        raise SystemExit(main())

    except KeyboardInterrupt:
        pass
