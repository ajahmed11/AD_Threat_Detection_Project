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
