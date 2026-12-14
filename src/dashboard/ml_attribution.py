"""
ml_attribution.py - label live ML anomaly alerts (rule 100600) with the
attack type of the nearest core-4 Wazuh rule alert in time.

The LSTM/BiLSTM/LogBERT detectors are unsupervised (trained on benign
windows only), so they cannot name an attack themselves. This module does
temporal alert correlation: an ML alert is attributed to the closest
core-4 rule alert within +/- WINDOW_S seconds, searching both backwards
and forwards because the ML scorer often fires before the rule alert.
ML alerts with no rule alert inside the window stay "unattributed".

Window is configurable:  ML_ATTR_WINDOW=45 python3 new_dash.py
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
    """Wazuh '2026-12-07T12:10:40.123+0545' -> epoch seconds (None if unparsable)."""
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
        self._rules = deque(maxlen=maxlen)  # (epoch, rule_id, attack)
        self._ml = deque(maxlen=maxlen)     # (epoch, event_dict, base_label)
        self._lock = threading.Lock()

    @staticmethod
    def _apply(event, base, attack, rule_id, dt):
        event["attack"] = f"{base} → {attack}"
        # Reclassify under the SAME canonical technique name as the rule-based
        # alert it was correlated with, so the dashboard's attack-type filter
        # (which compares attack_type, not the decorated display label) finds
        # this alert too when someone filters by e.g. "DCSync" - without this
        # line it stays stuck at the generic "ML anomaly" bucket forever, even
        # though it was in fact correlated.
        event["attack_type"] = attack
        event["attributed_attack"] = attack
        event["attributed_rule"] = rule_id
        event["attribution_dt"] = round(dt, 1)
        event["attribution"] = (
            f"Correlated with rule {rule_id} ({attack}), {dt:+.1f}s from the ML alert"
        )

    def on_event(self, event, alert, rule_id):
        """Call once per dashboard event, after the event dict is built."""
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
                        f"Unattributed: no core-4 rule alert within ±{self.window:.0f}s"
                    )
            elif rule_id in RULE_TO_ATTACK:
                atk = RULE_TO_ATTACK[rule_id]
                self._rules.append((t, rule_id, atk))
                # back-fill ML alerts that fired before this rule alert
                for mt, ev, base in self._ml:
                    dt = t - mt
                    if abs(dt) > self.window:
                        continue
                    prev = ev.get("attribution_dt")
                    if prev is None or abs(dt) < abs(prev):
                        self._apply(ev, base, atk, rule_id, dt)
