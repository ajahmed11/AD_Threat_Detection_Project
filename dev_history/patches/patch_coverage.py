#!/usr/bin/env python3
"""
patch_coverage.py — removes the now-cancelled CVE-scope column (noPac/PetitPotam)
from the Detection Coverage panel in new_dash.py, and collapses the grid to
single column since only the ML-validated column remains.
Usage: python3 patch_coverage.py /path/to/new_dash.py
"""
import sys, shutil, datetime, re

path = sys.argv[1] if len(sys.argv) > 1 else "new_dash.py"

backup = f"{path}.bak.{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}"
shutil.copy(path, backup)
print(f"[ok] backed up to {backup}")

with open(path, "r") as f:
    content = f.read()

# 1. Collapse the two-column grid to one column
old_css = ".coverage-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }"
new_css = ".coverage-grid { display: grid; grid-template-columns: 1fr; gap: 18px; }"
if old_css in content:
    content = content.replace(old_css, new_css)
    print("[ok] collapsed coverage-grid to single column")
else:
    print("[warn] coverage-grid CSS rule not found verbatim — skipped (check manually)")

# 2. Remove the entire "Wazuh rule-based only" column div (noPac/PetitPotam block)
pattern = re.compile(
    r'\s*<div class="coverage-col">\s*'
    r'<div class="coverage-col-label"[^>]*>Wazuh rule-based only.*?</div>\s*'
    r'<div class="coverage-chips">.*?</div>\s*'
    r'<div class="coverage-note">.*?</div>\s*'
    r'</div>',
    re.DOTALL
)
new_content, n = pattern.subn("", content)
if n == 1:
    content = new_content
    print("[ok] removed CVE-scope (noPac/PetitPotam) coverage column")
else:
    print(f"[warn] expected exactly 1 match for CVE coverage column, found {n} — skipped (check manually)")

with open(path, "w") as f:
    f.write(content)

print("[done] coverage panel patched")
