#!/usr/bin/env python3
"""
patch_navy_sidebar.py — adds a dark navy sidebar + topbar on top of the
light content area (hybrid SOC look), by appending override CSS rules
just before </style>. Nothing in .content / .panel / table / model-card
/ charts is touched; only .sidebar, .topbar and their descendants change.

Usage: python3 patch_navy_sidebar.py /path/to/new_dash.py /path/to/navy_overlay.txt
"""
import sys, shutil, datetime

path = sys.argv[1] if len(sys.argv) > 1 else "new_dash.py"
overlay_path = sys.argv[2] if len(sys.argv) > 2 else "navy_overlay.txt"

backup = f"{path}.bak.{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}"
shutil.copy(path, backup)
print(f"[ok] backed up to {backup}")

with open(path, "r") as f:
    content = f.read()

with open(overlay_path, "r") as f:
    overlay = f.read()

marker = "\n</style>"
if content.count(marker) != 1:
    print(f"[error] expected exactly 1 occurrence of '</style>' marker, found {content.count(marker)} — aborting")
    sys.exit(1)

new_content = content.replace(marker, overlay + marker, 1)

with open(path, "w") as f:
    f.write(new_content)

print(f"[ok] navy sidebar/topbar overlay appended ({len(overlay)} bytes)")

import py_compile
try:
    py_compile.compile(path, doraise=True)
    print("[ok] file still compiles as valid Python")
except py_compile.PyCompileError as e:
    print(f"[error] patched file failed to compile: {e}")
    print("[action] restoring backup")
    shutil.copy(backup, path)
    sys.exit(1)

print("[done] hybrid navy sidebar/topbar applied")
