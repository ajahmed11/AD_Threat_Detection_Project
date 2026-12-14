#!/usr/bin/env python3
"""
patch_light_theme.py — converts new_dash.py from its dark SOC theme to a
light theme, by remapping every hex color literal in the file (CSS :root
vars + the duplicate hardcoded hex values used in JS canvas code and the
Python RULE_MAP/MODEL_BADGES dicts, since those can't read CSS variables).

Usage: python3 patch_light_theme.py /path/to/new_dash.py
"""
import sys, shutil, datetime

path = sys.argv[1] if len(sys.argv) > 1 else "new_dash.py"

backup = f"{path}.bak.{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}"
shutil.copy(path, backup)
print(f"[ok] backed up to {backup}")

with open(path, "r") as f:
    content = f.read()

# old hex -> new hex. Every value below was confirmed present via an
# exhaustive file-wide hex scan before writing this map (no guessing).
COLOR_MAP = {
    "#0a0d12": "#f6f8fa",   # --bg
    "#0f1319": "#ffffff",   # --bg-elevated
    "#141922": "#ffffff",   # --surface
    "#1a212b": "#eef1f4",   # --surface-2
    "#232b36": "#dde3ea",   # --border
    "#2d3747": "#c2ccd6",   # --border-strong
    "#e4e9ef": "#16202c",   # --text
    "#8c97a5": "#51606f",   # --text-dim
    "#5a6572": "#93a0ad",   # --text-faint
    "#e5484d": "#c42b2f",   # --critical
    "#f0883e": "#c2690d",   # --high
    "#e0c341": "#96730a",   # --medium
    "#4e9fe0": "#1868c2",   # --low
    "#3fb67f": "#1f9361",   # --good
    "#00b8a9": "#0b8f82",   # --accent
    "#8a63d2": "#6c40c4",   # --accent-2
    "#c084fc": "#9b3fd4",   # logbert model badge (not in :root, used directly)
    "#6b7684": "#76838f",   # unmapped-rule / fallback icon gray
    "#b4c0cf": "#475569",   # raw-log <pre> text
    "#e8c547": "#8a6d1f",   # kerberoast(base)/spray icon color (medium family)
}

total_subs = 0
for old, new in COLOR_MAP.items():
    n = content.count(old)
    if n == 0:
        print(f"[warn] {old} not found (expected {new}) — skipped")
        continue
    content = content.replace(old, new)
    total_subs += n
    print(f"[ok] {old} -> {new}  ({n} occurrence{'s' if n != 1 else ''})")

with open(path, "w") as f:
    f.write(content)

print(f"[done] light theme applied, {total_subs} substitutions total")
