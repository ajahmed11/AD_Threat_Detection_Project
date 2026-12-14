#!/usr/bin/env python3
"""Pair each AR disable event with its nearest matching rule alert
(alert must precede the disable) and compute MTTR."""
import re
from datetime import datetime, timedelta

# --- AR disable events for 2026-12-07 (from active-responses.log) ---
AR_LOG = """
2026/12/07 08:55:24 maya 100510
2026/12/07 08:55:26 maya 100510
2026/12/07 08:55:41 adm.rthapa 100514
2026/12/07 08:55:43 adm.rthapa 100514
2026/12/07 08:55:46 adm.rthapa 100514
2026/12/07 08:56:56 maya 100510
2026/12/07 08:56:58 maya 100510
2026/12/07 08:57:14 adm.rthapa 100514
2026/12/07 08:57:16 adm.rthapa 100514
2026/12/07 08:57:19 adm.rthapa 100514
2026/12/07 09:05:22 svc_sql 100512
2026/12/07 09:09:03 maya 100510
2026/12/07 09:09:06 maya 100510
2026/12/07 09:09:21 adm.rthapa 100514
2026/12/07 09:09:24 adm.rthapa 100514
2026/12/07 09:09:26 adm.rthapa 100514
2026/12/07 09:15:16 maya 100510
2026/12/07 09:15:18 maya 100510
2026/12/07 09:15:33 adm.rthapa 100514
2026/12/07 09:15:35 adm.rthapa 100514
2026/12/07 09:15:38 adm.rthapa 100514
2026/12/07 09:42:04 maya 100510
2026/12/07 09:42:06 maya 100510
2026/12/07 09:43:46 maya 100510
2026/12/07 09:43:48 maya 100510
2026/12/07 09:45:29 maya 100510
2026/12/07 09:45:31 maya 100510
2026/12/07 09:47:03 maya 100510
2026/12/07 09:47:05 maya 100510
2026/12/07 09:51:28 maya 100510
2026/12/07 09:51:30 maya 100510
2026/12/07 10:03:09 maya 100510
2026/12/07 10:03:11 maya 100510
2026/12/07 10:04:46 maya 100510
2026/12/07 10:04:48 maya 100510
2026/12/07 10:06:23 maya 100510
2026/12/07 10:06:25 maya 100510
2026/12/07 10:08:00 maya 100510
2026/12/07 10:08:02 maya 100510
2026/12/07 10:09:37 maya 100510
2026/12/07 10:09:40 maya 100510
2026/12/07 10:11:14 maya 100510
2026/12/07 10:11:17 maya 100510
2026/12/07 10:33:23 adm.rthapa 100514
2026/12/07 10:33:26 adm.rthapa 100514
2026/12/07 10:33:28 adm.rthapa 100514
2026/12/07 10:35:09 adm.rthapa 100514
2026/12/07 10:35:11 adm.rthapa 100514
2026/12/07 10:35:13 adm.rthapa 100514
2026/12/07 11:31:23 adm.rthapa 100514
2026/12/07 11:31:25 adm.rthapa 100514
2026/12/07 11:31:27 adm.rthapa 100514
2026/12/07 11:33:07 adm.rthapa 100514
2026/12/07 11:33:09 adm.rthapa 100514
2026/12/07 11:33:12 adm.rthapa 100514
2026/12/07 11:34:52 adm.rthapa 100514
2026/12/07 11:34:55 adm.rthapa 100514
2026/12/07 11:34:57 adm.rthapa 100514
2026/12/07 11:36:36 adm.rthapa 100514
2026/12/07 11:36:39 adm.rthapa 100514
2026/12/07 11:36:41 adm.rthapa 100514
2026/12/07 12:22:47 svc_sql 100512
2026/12/07 12:53:07 adm.rthapa 100514
2026/12/07 12:53:09 adm.rthapa 100514
2026/12/07 12:53:11 adm.rthapa 100514
2026/12/07 12:53:16 maya 100510
2026/12/07 12:53:18 maya 100510
""".strip().splitlines()

ar_events = []
for line in AR_LOG:
    date, time_, acct, rule = line.split()
    dt = datetime.strptime(f"{date} {time_}", "%Y/%m/%d %H:%M:%S")
    ar_events.append((dt, acct, int(rule)))

def load_alert_times(path, rule_id):
    out = []
    with open(path) as f:
        for line in f:
            m = re.search(r'"timestamp":"([^"]+)"', line)
            if m:
                ts = m.group(1)
                ts_clean = ts.split("+")[0].split("Z")[0]
                dt = datetime.strptime(ts_clean, "%Y-%m-%dT%H:%M:%S.%f")
                out.append((dt, rule_id))
    return out

alerts = (load_alert_times("asrep_times.txt", 100510) +
          load_alert_times("dcsync_times.txt", 100514))
alerts.sort()

print(f"{'TIME':<12}{'ACCOUNT':<14}{'RULE':<7}{'ALERT TIME':<16}{'LATENCY(s)':<10}")
latencies_by_rule = {}
for dt, acct, rule in ar_events:
    cands = [a for a in alerts if a[1] == rule and a[0] <= dt and (dt - a[0]) <= timedelta(seconds=30)]
    if cands:
        alert_dt = max(cands, key=lambda a: a[0])[0]
        lat = (dt - alert_dt).total_seconds()
        latencies_by_rule.setdefault(rule, []).append(lat)
        print(f"{dt.strftime('%H:%M:%S'):<12}{acct:<14}{rule:<7}{alert_dt.strftime('%H:%M:%S.%f')[:-3]:<16}{lat:<10.2f}")
    else:
        print(f"{dt.strftime('%H:%M:%S'):<12}{acct:<14}{rule:<7}{'NO MATCH':<16}{'-':<10}")

print("\n=== MTTR SUMMARY (2026-12-07) ===")
for rule, lats in latencies_by_rule.items():
    n = len(lats)
    print(f"Rule {rule}: n={n}  mean={sum(lats)/n:.2f}s  min={min(lats):.2f}s  max={max(lats):.2f}s")
