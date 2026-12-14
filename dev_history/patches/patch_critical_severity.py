#!/usr/bin/env python3
"""
Bump DCSync (rule 100514) to 'critical' severity in RULE_MAP inside new_dash.py.

Purpose: Severity Mix donut on the Analytics tab currently shows 0 critical
because no rule in RULE_MAP is tagged "critical". DCSync (full domain
replication) is the most severe AD attack in this project's scope, so it
gets bumped from its current severity to "critical" for report/demo figures.

Safety: backs up the original file with a timestamp, edits in memory, writes
back, then py_compile-checks the result. Auto-restores from backup on any
compile failure.
"""
import re
import shutil
import py_compile
import sys
import time

TARGET = "new_dash.py"


def main():
    with open(TARGET, "r", encoding="utf-8") as f:
        content = f.read()

    backup_path = f"{TARGET}.bak.{int(time.time())}"
    shutil.copy2(TARGET, backup_path)
    print(f"[info] backup written to {backup_path}")

    # Locate the RULE_MAP dict entry for rule 100514 (DCSync) and show its
    # current block before editing, so we can confirm what changes.
    # Entries look like:
    #   100514: {"attack": "DCSync", "severity": "high", "ar": True, ...}
    # severity value may be any quote style / whitespace; rule key may have
    # trailing comment. We match the dict literal for key 100514 and replace
    # only its severity value.
    entry_pattern = re.compile(
        r'(100514\s*:\s*\{[^}]*?["\']severity["\']\s*:\s*["\'])([a-zA-Z]+)(["\'])'
    )

    matches = list(entry_pattern.finditer(content))
    if not matches:
        print("[error] could not find a RULE_MAP entry for rule 100514 with a "
              "'severity' key matching the expected pattern. No changes made.")
        sys.exit(1)
    if len(matches) > 1:
        print(f"[warn] found {len(matches)} matches for rule 100514 severity; "
              "expected exactly 1. Aborting to avoid an ambiguous edit.")
        sys.exit(1)

    m = matches[0]
    old_severity = m.group(2)
    print(f"[info] found rule 100514 current severity: '{old_severity}'")

    if old_severity == "critical":
        print("[info] rule 100514 is already 'critical' — nothing to do.")
        sys.exit(0)

    new_content = content[:m.start()] + m.group(1) + "critical" + m.group(3) + content[m.end():]

    with open(TARGET, "w", encoding="utf-8") as f:
        f.write(new_content)

    print(f"[ok] rule 100514 severity changed: '{old_severity}' -> 'critical'")

    try:
        py_compile.compile(TARGET, doraise=True)
        print("[ok] py_compile check passed")
    except py_compile.PyCompileError as e:
        print(f"[error] py_compile failed after edit: {e}")
        shutil.copy2(backup_path, TARGET)
        print("[recovered] restored original file from backup")
        sys.exit(1)

    print("[done] patch applied successfully. Restart the dashboard to pick up the change.")


if __name__ == "__main__":
    main()
