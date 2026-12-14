#!/usr/bin/env python3
"""
patch_slate_bg.py — shifts the light content-area background off pure
white to a muted cool security-slate tint (--bg/--bg-elevated/--surface/
--surface-2/--border/--border-strong), by appending a :root override
just before </style>. CSS custom properties cascade, so this later
:root block overrides only those six values; nothing else changes.

Usage: python3 patch_slate_bg.py /path/to/new_dash.py /path/to/slate_overlay.txt
"""
import sys, shutil, datetime

path = sys.argv[1] if len(sys.argv) > 1 else "new_dash.py"
overlay_path = sys.argv[2] if len(sys.argv) > 2 else "slate_overlay.txt"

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

print(f"[ok] security-slate background overlay appended ({len(overlay)} bytes)")

import py_compile
try:
    py_compile.compile(path, doraise=True)
    print("[ok] file still compiles as valid Python")
except py_compile.PyCompileError as e:
    print(f"[error] patched file failed to compile: {e}")
    print("[action] restoring backup")
    shutil.copy(backup, path)
    sys.exit(1)

print("[done] security-slate content background applied")
