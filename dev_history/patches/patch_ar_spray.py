#!/usr/bin/env python3
"""
Adds rules 100513 and 100515 (password spraying) to the existing
disable-account Active Response binding in ossec.conf, so spray
detections get automated containment like AS-REP/Kerberoasting-burst/DCSync.

Usage: python3 patch_ar_spray.py [path-to-ossec.conf]
Default path: /var/ossec/etc/ossec.conf
"""
import sys
import time
import shutil
import xml.etree.ElementTree as ET

CONF_PATH = sys.argv[1] if len(sys.argv) > 1 else "/var/ossec/etc/ossec.conf"

OLD = "<rules_id>100510,100512,100514</rules_id>"
NEW = "<rules_id>100510,100512,100513,100514,100515</rules_id>"


def must_replace(content, old, new, label):
    count = content.count(old)
    if count != 1:
        print(f"[FAIL] expected exactly 1 occurrence of {label!r}, found {count}")
        sys.exit(1)
    return content.replace(old, new, 1)


def validate_xml(content, label):
    try:
        ET.fromstring("<root>" + content + "</root>")
    except ET.ParseError as e:
        print(f"[FAIL] {label} is not well-formed after the edit: {e}")
        sys.exit(1)


def main():
    with open(CONF_PATH, "r", encoding="utf-8") as f:
        original = f.read()

    if NEW in original:
        print(f"[info] rules 100513/100515 are already bound to disable-account — nothing to do")
        return

    backup_path = f"{CONF_PATH}.bak.{int(time.time())}"
    shutil.copy2(CONF_PATH, backup_path)
    print(f"[info] backed up {CONF_PATH} -> {backup_path}")

    patched = must_replace(original, OLD, NEW, "active-response rules_id (AS-REP/Kerberoasting-burst/DCSync)")

    validate_xml(patched, CONF_PATH)

    with open(CONF_PATH, "w", encoding="utf-8") as f:
        f.write(patched)

    # Confirm on disk
    with open(CONF_PATH, "r", encoding="utf-8") as f:
        final = f.read()
    if NEW not in final:
        print("[FAIL] write did not take effect as expected; restoring backup")
        shutil.copy2(backup_path, CONF_PATH)
        sys.exit(1)

    print(f"[OK] active-response rules_id now includes 100513,100515")
    print(f"[info] total <active-response> blocks in file: {final.count('<active-response>')} (expected unchanged)")
    print("[next] restart the manager: sudo systemctl restart wazuh-manager")


if __name__ == "__main__":
    main()
