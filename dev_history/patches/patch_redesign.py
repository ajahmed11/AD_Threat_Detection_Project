#!/usr/bin/env python3
"""
patch_redesign.py — visual polish pass for new_dash.py: swaps the entire
<style>...</style> block for a refined version (better typography, card
elevation/shadows, rounded pill badges, hover micro-interactions, a live
pulsing status dot). Every CSS selector the JS references (classes/ids)
is kept identical — only property values and a few harmless new rules
change, so no JS behavior is affected.

Usage: python3 patch_redesign.py /path/to/new_dash.py /path/to/new_css.txt
"""
import sys, shutil, datetime, re

path = sys.argv[1] if len(sys.argv) > 1 else "new_dash.py"
css_path = sys.argv[2] if len(sys.argv) > 2 else "new_css.txt"

backup = f"{path}.bak.{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}"
shutil.copy(path, backup)
print(f"[ok] backed up to {backup}")

with open(path, "r") as f:
    content = f.read()

with open(css_path, "r") as f:
    new_css = f.read()

pattern = re.compile(r'(<style>\n).*?(\n</style>)', re.DOTALL)
new_content, n = pattern.subn(lambda m: m.group(1) + new_css + m.group(2), content, count=1)

if n != 1:
    print(f"[error] expected exactly 1 <style>...</style> block, found {n} — aborting, no changes written")
    sys.exit(1)

with open(path, "w") as f:
    f.write(new_content)

print(f"[ok] style block replaced ({len(new_css)} bytes)")

# sanity check: the file must still be valid Python
import py_compile
try:
    py_compile.compile(path, doraise=True)
    print("[ok] file still compiles as valid Python")
except py_compile.PyCompileError as e:
    print(f"[error] patched file failed to compile: {e}")
    print(f"[action] restoring backup")
    shutil.copy(backup, path)
    sys.exit(1)

print("[done] dashboard redesign applied")
