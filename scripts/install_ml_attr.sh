#!/usr/bin/env bash
# install_ml_attr.sh - add ML attack attribution to the live dashboard
# Run on wazuh-siem:  bash /mnt/hgfs/raw/install_ml_attr.sh
set -e
cd /root/AD_Threat_Detection/Live_Detection

cat > ml_attribution.py <<'EOF'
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
EOF

cat > patch_dash.py <<'EOF'
#!/usr/bin/env python3
import re, shutil, sys, time, py_compile

path = sys.argv[1] if len(sys.argv) > 1 else "new_dash.py"
src = open(path, encoding="utf-8").read()
if "MLAttributor" in src:
    sys.exit(f"[skip] {path} is already patched")

bak = f"{path}.bak-{time.strftime('%Y%m%d-%H%M%S')}"
shutil.copy2(path, bak)
lines = src.splitlines(keepends=True)

before = len(lines)
lines = [l for l in lines if not re.match(r"^\s*10052[0-6]\s*:\s*\{", l)]
print(f"[ok] removed {before - len(lines)} CVE rule entries from RULE_MAP")

i = next(n for n, l in enumerate(lines) if l.startswith("RULE_MAP = {"))
lines[i:i] = ["from ml_attribution import MLAttributor\n",
              "ATTRIBUTOR = MLAttributor()\n\n"]
print("[ok] added MLAttributor import")

j = next(n for n, l in enumerate(lines) if 'print(f"[ALERT]' in l)
indent = re.match(r"^(\s*)", lines[j]).group(1)
lines[j:j] = [f"{indent}ATTRIBUTOR.on_event(event, alert, rule_id)\n"]
print(f"[ok] hooked attributor at line {j + 1}")

out = "".join(lines)
old = '<td class="t-attack">${iconBadge}<span>${ev.attack}</span>${arTag}</td>'
new = '<td class="t-attack">${iconBadge}<span title="${ev.attribution || \'\'}">${ev.attack}</span>${arTag}</td>'
if old in out:
    out = out.replace(old, new)
    print("[ok] added attribution tooltip to alert table")
else:
    print("[warn] attack cell not found - tooltip skipped (labels still work)")

open(path, "w", encoding="utf-8").write(out)
py_compile.compile(path, doraise=True)
print(f"[done] {path} patched and compiles. Backup: {bak}")
EOF

ls -l ml_attribution.py patch_dash.py
python3 patch_dash.py new_dash.py || true
grep -c MLAttributor new_dash.py
fuser -k 5000/tcp || true; sleep 1
nohup python3 new_dash.py > dash.log 2>&1 &
sleep 3; head -3 dash.log
