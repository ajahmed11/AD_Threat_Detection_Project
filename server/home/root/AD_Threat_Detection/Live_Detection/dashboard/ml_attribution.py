"""
ml_attribution.py - label live ML anomaly alerts (rule 100600) with the
attack type of the nearest core-4 Wazuh rule alert in time (temporal
alert correlation; the unsupervised models cannot name attacks).
Window: ML_ATTR_WINDOW env var, default 30 s.
"""
import os
import threading
from collections import deque
from datetime import datetime

ML_RULE = 100600
RULE_TO_ATTACK = {
    100510: "AS-REP Roasting",
    100511: "Kerberoasting",
    100512: "Kerberoasting",
    100513: "Password Spray",
    100515: "Password Spray",
    100514: "DCSync",
}
WINDOW_S = float(os.environ.get("ML_ATTR_WINDOW", "30"))


def wazuh_epoch(alert):
    ts = alert.get("timestamp", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(ts, fmt).timestamp()
        except ValueError:
            continue
    return None


class MLAttributor:
    def __init__(self, window_s=WINDOW_S, maxlen=2000):
        self.window = window_s
        self._rules = deque(maxlen=maxlen)
        self._ml = deque(maxlen=maxlen)
        self._lock = threading.Lock()

    @staticmethod
    def _apply(event, base, attack, rule_id, dt):
        event["attack"] = f"{base} \u2192 {attack}"
        event["attributed_attack"] = attack
        event["attributed_rule"] = rule_id
        event["attribution_dt"] = round(dt, 1)
        event["attribution"] = (
            f"Correlated with rule {rule_id} ({attack}), {dt:+.1f}s from the ML alert"
        )

    def on_event(self, event, alert, rule_id):
        t = wazuh_epoch(alert)
        if t is None:
            return
        with self._lock:
            if rule_id == ML_RULE:
                base = event["attack"]
                self._ml.append((t, event, base))
                cands = [r for r in self._rules if abs(r[0] - t) <= self.window]
                if cands:
                    rt, rid, atk = min(cands, key=lambda r: abs(r[0] - t))
                    self._apply(event, base, atk, rid, rt - t)
                else:
                    event["attribution"] = (
                        f"Unattributed: no core-4 rule alert within \u00b1{self.window:.0f}s"
                    )
            elif rule_id in RULE_TO_ATTACK:
                atk = RULE_TO_ATTACK[rule_id]
                self._rules.append((t, rule_id, atk))
                for mt, ev, base in self._ml:
                    dt = t - mt
                    if abs(dt) > self.window:
                        continue
                    prev = ev.get("attribution_dt")
                    if prev is None or abs(dt) < abs(prev):
                        self._apply(ev, base, atk, rule_id, dt)
