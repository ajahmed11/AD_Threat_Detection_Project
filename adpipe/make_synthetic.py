"""SMOKE TEST ONLY. Generates Wazuh-shaped archive lines + runs files to exercise the
pipeline end to end. Results are meaningless; this only proves the plumbing works."""

import json, random, gzip, datetime as dt
from pathlib import Path
import sys
sys.path.insert(0, "src")
import config

random.seed(0)
RAW = config.RAW_DIR
(RAW / "archives_clean").mkdir(parents=True, exist_ok=True)

HOSTS = ["DC01", "IT-PC01", "MK-PC01"]
BEN_EVENTS = [("4624", {"logonType": "3"}), ("4634", {}), ("4769", {"ticketEncryptionType": "0x12"}),
              ("4768", {"preAuthType": "2"}), ("5145", {})]

def ev(ts, host, eid, ed):

    return {"timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000",
            "agent": {"name": host},
            "data": {"win": {"system": {"eventID": eid}, "eventdata": ed}}}

def write_day(path, day, attacks, gzipped=False):

    lines = []
    base = dt.datetime(2026, day[0], day[1], 1, 0, 0)
    # benign stream across the day (null byte injected to test robustness)

    for i in range(4000):
        ts = base + dt.timedelta(seconds=i * 15 + random.randint(0, 5))
        eid, ed = random.choice(BEN_EVENTS)
        lines.append(json.dumps(ev(ts, random.choice(HOSTS), eid, dict(ed))))

    # attack bursts

    for (atk, t0, kind) in attacks:

        for j in range(random.randint(3, 8)):
            ts = t0 + dt.timedelta(seconds=j)

            if atk == "asrep":
                e = ev(ts, "DC01", "4768", {"preAuthType": "0", "targetUserName": "maya"})

            elif atk == "kerberoast":
                e = ev(ts, "DC01", "4769", {"ticketEncryptionType": "0x17", "serviceName": "svc_sql"})

            elif atk == "dcsync":
                e = ev(ts, "DC01", "4662", {"subjectUserName": "adm.rthapa"})

            else:

                e = ev(ts, "DC01", "4625", {"status": "0xc000006a", "ipAddress": "192.168.100.50"})
            lines.append(json.dumps(e))
    blob = "".join(l + ("\x00" if random.random() < 0.01 else "") + "\n" for l in lines)

    if gzipped:
        gzip.open(path, "wb").write(blob.encode())

    else:
        Path(path).write_text(blob)

runs_frozen, runs_all = [], []

def run(rid, atk, t0, dur=4, clean=True):
    rec = {"run_id": rid, "attack": atk, "tool": "impacket", "src": "192.168.100.50",
           "start": t0.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
           "end": (t0 + dt.timedelta(seconds=dur)).strftime("%Y-%m-%dT%H:%M:%S.000Z")}
    runs_all.append(rec)

    if clean:
        runs_frozen.append(rec)

# Nov 9: many clean runs + a few failed (masked) + build archive
nov_attacks = []
base = dt.datetime(2026, 11, 9, 2, 0, 0)

for k in range(22):

    for atk in ("asrep", "dcsync", "kerberoast", "spray"):

        t0 = base + dt.timedelta(minutes=5 * k + {"asrep":0,"dcsync":1,"kerberoast":2,"spray":3}[atk])
        clean = not (k % 7 == 0 and atk in ("asrep", "dcsync"))  # some failed
        run(f"2026110_{atk}_{k}", atk, t0, clean=clean)
        nov_attacks.append((atk, t0, atk))

write_day(config.ARCHIVE_FILES[0], (11, 9), nov_attacks)

# Oct 22: a few clean asrep
oct_attacks = []
base = dt.datetime(2026, 10, 22, 23, 0, 0)

for k in range(5):
    t0 = base + dt.timedelta(minutes=10 * k)
    run(f"2026102_asrep_{k}", "asrep", t0, clean=True)
    oct_attacks.append(("asrep", t0, "asrep"))

write_day(config.ARCHIVE_FILES[1], (10, 22), oct_attacks)

Path(config.FROZEN_RUNS).write_text("".join(json.dumps(r) + "\n" for r in runs_frozen))
Path(config.ALL_RUNS).write_text("".join(json.dumps(r) + "\n" for r in runs_all))
print(f"synthetic: {len(runs_frozen)} frozen runs, {len(runs_all)} total runs")
