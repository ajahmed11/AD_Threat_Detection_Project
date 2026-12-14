"""Live ML anomaly service.

Tails the Wazuh archive stream (archives.json), keeps a sliding window of the last W
log keys per host, scores each window with the trained model and, when the score is >=
the validation-chosen threshold, appends an alert line to --out. Wazuh ingests --out
via a <localfile> (log_format json) and rule 100600 turns it into a normal Wazuh alert.

    # live (on the manager)
    python -m adserve.service --bundle-dir serve_bundle --follow /var/ossec/logs/archives/archives.json --out /var/ossec/logs/ml/anomalies.json

    python -m adserve.service --bundle-dir serve_bundle --replay archives.json --out anoms.json
"""

from __future__ import annotations
import argparse
import json
import os
import re
import sys
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from .featurizer import Featurizer, _get
from .scorer import Scorer

MAX_GAP_S = 300          # same as adpipe config.MAX_GAP_SECONDS: never window across a gap


def _ts(ev: dict) -> float:
    
    t = ev.get("timestamp")
    
    try:
        t = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", t)
        if t.endswith("Z"):
            t = t[:-1] + "+00:00"
        t = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", t)
        if t.endswith("Z"):
            t = t[:-1] + "+00:00"
        return datetime.fromisoformat(t).timestamp()
    except Exception:
        return time.time()


class HostState:
    
    __slots__ = ("ids", "keys", "meta", "last_t", "since_score", "last_alert")

    def __init__(self, w: int):
    
        self.ids, self.keys, self.meta = deque(maxlen=w), deque(maxlen=w), deque(maxlen=w)
        self.last_t, self.since_score, self.last_alert = 0.0, 0, 0.0


class Detector:
    
    def __init__(self, scorer: Scorer, stride: int, cooldown_s: float, out_path: Path | None):
        self.s = scorer
        self.feat = Featurizer(scorer.meta, scorer.vocab)
        self.stride, self.cooldown = stride, cooldown_s
        self.hosts: dict[str, HostState] = {}
        self.out = out_path
        self.n_events = self.n_windows = self.n_alerts = 0
        self.max_score = 0.0
        self.scores = []

    def handle(self, ev: dict, now: float | None = None):
    
        r = self.feat(ev)
        if r is None:
            return None
        host, key, kid = r
        t = _ts(ev)
        st = self.hosts.setdefault(host, HostState(self.s.window))
        if st.ids and t - st.last_t > MAX_GAP_S:           # segment break, as in training
            st.ids.clear(); st.keys.clear(); st.meta.clear(); st.since_score = 0
        st.last_t = t
        ed = _get(ev, "data.win.eventdata") or {}
        st.ids.append(kid); st.keys.append(key)
        st.meta.append({"user": ed.get("targetUserName") or ed.get("subjectUserName"),
                        "src_ip": ed.get("ipAddress"), "service": ed.get("serviceName"),
                        "ts": ev.get("timestamp")})
        self.n_events += 1
        st.since_score += 1
        if len(st.ids) < self.s.window or st.since_score < self.stride:
            return None
        st.since_score = 0
        t0 = time.perf_counter()
        score, pos = self.s.score(list(st.ids))
        lat_ms = (time.perf_counter() - t0) * 1000
        self.n_windows += 1
        self.max_score = max(self.max_score, score)
        self.scores.append(score)
    
        if score < self.s.threshold:
            return None
    
        if t - st.last_alert < self.cooldown:               # de-duplicate bursts
    
            return None
        st.last_alert = t
        self.n_alerts += 1
        m = st.meta[pos]
    
        alert = {
            "ml_detector": "adserve",
            "ml_model": self.s.arch,
            "ml_host": host,
            "ml_score": round(score, 3),
            "ml_threshold": round(self.s.threshold, 3),
            "ml_top_key": st.keys[pos],
            "ml_user": m["user"], "ml_src_ip": m["src_ip"], "ml_service": m["service"],
            "ml_event_time": m["ts"],
            "ml_window_end": ev.get("timestamp"),
            "ml_latency_ms": round(lat_ms, 2),
        }
        self._emit(alert)
    
        return alert

    def _emit(self, alert: dict):
    
        line = json.dumps(alert, separators=(",", ":"))
        if self.out:
            self.out.parent.mkdir(parents=True, exist_ok=True)
            with open(self.out, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        print(line, flush=True)


def _follow(path: Path, from_start: bool):
    
    """tail -F: survive rotation/truncation."""
    f, ino = None, None
    
    while True:
        try:
            st = os.stat(path)
            if f is None or st.st_ino != ino or st.st_size < f.tell():
                if f:
                    f.close()
                f = open(path, encoding="utf-8", errors="ignore")
                ino = st.st_ino
                if not from_start:
                    f.seek(0, os.SEEK_END)
                from_start = True        # after a rotation read the new file from the top
            line = f.readline()
    
            if line:
                yield line
    
            else:
    
                time.sleep(0.2)
        except FileNotFoundError:
            time.sleep(1.0)


def _replay(path: Path):
    
    with open(path, encoding="utf-8", errors="ignore") as f:
        yield from f


def main(argv=None) -> int:
    
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--bundle-dir", default="serve_bundle")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--follow", type=Path, help="tail this archives.json (live)")
    g.add_argument("--replay", type=Path, help="score an existing file once, then exit")
    ap.add_argument("--out", type=Path, default=Path("anomalies.json"))
    ap.add_argument("--stride", type=int, default=1, help="score every N events per host")
    ap.add_argument("--cooldown", type=float, default=60.0, help="seconds between alerts per host")
    ap.add_argument("--threshold", type=float, default=None,
                    help="override the bundle threshold (e.g. to test calibration)")
    ap.add_argument("--from-start", action="store_true", help="--follow: read the file from the start")
    a = ap.parse_args(argv)

    sc = Scorer(a.bundle_dir)
    
    if a.threshold is not None:
    
        sc.threshold = a.threshold
    det = Detector(sc, a.stride, a.cooldown, a.out)
    
    print(f"[adserve] model={sc.arch} thr={sc.threshold:.3f} W={sc.window} "
          f"sha256={sc.sha256[:12]}.. out={a.out}", file=sys.stderr)
    src = _follow(a.follow, a.from_start) if a.follow else _replay(a.replay)
    
    try:
        for line in src:
            line = line.replace("\x00", "").strip()
    
            if not line:
                continue
    
            try:
                ev = json.loads(line)
    
            except json.JSONDecodeError:
                continue
            det.handle(ev)
    
    except KeyboardInterrupt:
        pass
    
    import statistics as st
    
    sc_s = sorted(det.scores)
    pct = (lambda q: sc_s[int(q * (len(sc_s) - 1))]) if sc_s else (lambda q: 0.0)
    print(f"[adserve] events={det.n_events} windows={det.n_windows} alerts={det.n_alerts} "
          f"| score p50={pct(.5):.2f} p95={pct(.95):.2f} p99={pct(.99):.2f} max={det.max_score:.2f} "
          f"thr={sc.threshold:.2f}", file=sys.stderr)
    
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
