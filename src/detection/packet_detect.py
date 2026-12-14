#!/usr/bin/env python3
"""Packet-inspection detectors for AD attacks (Kerberos / SMB / DRSUAPI) using tshark.

Usage:
    python packet_detect.py capture.pcapng --dc 192.168.100.10 -o detections.csv

Output: one row per detection (ts_epoch, detector, src_ip, target, detail).
Detectors:
    asrep_roast  AS-REP returned for an AS-REQ that carried no PA-ENC-TIMESTAMP
    kerberoast   TGS-REP with RC4 (etype 23) ticket for a non-machine, non-krbtgt SPN
    spray        >= SPRAY_USERS distinct NAMED usernames authenticated (success OR
                 failure) from one source to one dest within SPRAY_WINDOW s. Breadth
                 of accounts touched, not failure count, is the signal: a spray with
                 a correctly-guessed shared password succeeds against most accounts,
                 so requiring failures misses it entirely.
    dcsync       RPC bind to the DRSUAPI interface UUID from a host that is not a DC
                 (DRSGetNCChanges itself is usually sealed/encrypted at the RPC layer,
                 so opnum is not visible in cleartext; the interface bind negotiation
                 that precedes it is, and is used here instead)
Thresholds are constants below so they can be tuned on validation data only.
"""
import argparse
import csv
import subprocess
import sys
from collections import defaultdict, deque

SPRAY_USERS = 5      # distinct failing usernames
SPRAY_WINDOW = 60.0  # seconds
RC4 = "23"
DRSUAPI_UUID = "e3514235-4b06-11d1-ab04-00c04fc2dcd2"

FIELDS = [
    "frame.time_epoch", "ip.src", "ip.dst",
    "kerberos.msg_type", "kerberos.CNameString", "kerberos.SNameString",
    "kerberos.padata_type", "kerberos.etype", "kerberos.error_code",
    "smb2.nt_status", "ntlmssp.auth.username",
    "dcerpc.pkt_type", "dcerpc.cn_bind_to_uuid",
]

TSHARK = "tshark"  # overridden by --tshark


def read_packets(pcap: str):
    """Stream tshark output as dicts. '|' separates repeated occurrences of a field."""
    cmd = [TSHARK, "-r", pcap, "-Y",
           "kerberos or ntlmssp.auth.username or dcerpc.pkt_type==11 or epm",
           "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=|"]
    for f in FIELDS:
        cmd += ["-e", f]
    # tshark wants a literal tab, not the string "/t"
    cmd[cmd.index("separator=/t")] = "separator=\t"
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             text=True, bufsize=1)
    for line in proc.stdout:
        parts = line.rstrip("\n").split("\t")
        parts += [""] * (len(FIELDS) - len(parts))
        yield dict(zip(FIELDS, parts))
    proc.wait()


def first(v: str) -> str:
    return v.split("|")[0] if v else ""


def detect(pcap: str, dc_ips: set):
    out = []
    last_asreq_has_ts = {}                       # (client_ip, cname) -> bool
    spray = defaultdict(deque)                   # src -> deque[(ts, user)]
    spray_flagged = {}                           # src -> last flag ts (debounce)
    dcsync_seen = set()

    for p in read_packets(pcap):
        try:
            ts = float(p["frame.time_epoch"])
        except ValueError:
            continue
        src, dst = p["ip.src"], p["ip.dst"]
        mtype = first(p["kerberos.msg_type"])
        cname = first(p["kerberos.CNameString"])
        sname = first(p["kerberos.SNameString"])
        padata = p["kerberos.padata_type"].split("|")

        # --- AS-REP roasting -------------------------------------------------
        if mtype == "10":                        # AS-REQ
            last_asreq_has_ts[(src, cname)] = "2" in padata   # 2 = PA-ENC-TIMESTAMP
        elif mtype == "11":                      # AS-REP (src = KDC, dst = client)
            if last_asreq_has_ts.get((dst, cname)) is False:
                out.append((ts, "asrep_roast", dst, cname, "AS-REP without pre-auth"))

        # --- Kerberoasting ---------------------------------------------------
        elif mtype == "13":                      # TGS-REP
            etypes = p["kerberos.etype"].split("|")
            if (RC4 in etypes and sname and not sname.lower().startswith("krbtgt")
                    and not sname.endswith("$")):
                out.append((ts, "kerberoast", dst, sname, "RC4 service ticket"))

        # --- Password spraying: breadth of distinct accounts authenticated ----
        # (success or failure) against one destination from one source, in a
        # short window. A successful spray looks like MANY accounts logging in
        # from one host in seconds, not a run of failures.
        ntlm_user = first(p["ntlmssp.auth.username"])
        if ntlm_user and ntlm_user.upper() not in ("NULL", "ANONYMOUS"):
            q = spray[(src, dst)]
            q.append((ts, ntlm_user.lower()))
            while q and ts - q[0][0] > SPRAY_WINDOW:
                q.popleft()
            distinct = {u for _, u in q}
            if len(distinct) >= SPRAY_USERS and ts - spray_flagged.get((src, dst), 0) > SPRAY_WINDOW:
                spray_flagged[(src, dst)] = ts
                out.append((ts, "spray", src, dst, f"{len(distinct)} distinct accounts in {SPRAY_WINDOW:.0f}s"))

        # --- DCSync (RPC bind to DRSUAPI interface, not the sealed opnum call) -
        if first(p["dcerpc.pkt_type"]) == "11":   # BIND
            uuids = p["dcerpc.cn_bind_to_uuid"].split("|")
            if DRSUAPI_UUID in uuids and src not in dc_ips:
                key = (src, int(ts // 5))         # debounce per 5 s
                if key not in dcsync_seen:
                    dcsync_seen.add(key)
                    out.append((ts, "dcsync", src, dst, "DRSUAPI RPC bind from non-DC"))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--dc", nargs="+", default=["192.168.100.10"], help="DC IPs (allowed to replicate)")
    ap.add_argument("-o", "--out", default="detections.csv")
    ap.add_argument("--tshark", default="tshark", help="Path to tshark.exe if not on PATH")
    a = ap.parse_args()
    global TSHARK
    TSHARK = a.tshark
    rows = detect(a.pcap, set(a.dc))
    with open(a.out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["ts_epoch", "detector", "src_ip", "target", "detail"])
        w.writerows(rows)
    print(f"{len(rows)} detections -> {a.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
