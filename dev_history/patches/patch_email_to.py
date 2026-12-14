#!/usr/bin/env python3
"""
Update the <email_to> address in /var/ossec/etc/ossec.conf's main <global>
block to AJ's real address, for realism in report/demo screenshots. Mail
still never leaves the VM (no internet) -- it's captured by the local
debug SMTP sink on localhost:25, same as before.
"""
import shutil
import sys
import time
import xml.etree.ElementTree as ET

TARGET = "ossec.conf"
NEW_EMAIL_TO = "cybr601@gmail.com"


def must_replace(content, old, new, label):
    count = content.count(old)
    if count != 1:
        print(f"[error] expected exactly 1 occurrence of anchor '{label}', found {count}. Aborting.")
        sys.exit(1)
    return content.replace(old, new, 1)


def main():
    with open(TARGET, "r", encoding="utf-8") as f:
        content = f.read()

    backup_path = f"{TARGET}.bak.{int(time.time())}"
    shutil.copy2(TARGET, backup_path)
    print(f"[info] backup written to {backup_path}")

    old_line = "    <email_to>analyst@ad-soc.local</email_to>"
    new_line = f"    <email_to>{NEW_EMAIL_TO}</email_to>"
    content = must_replace(content, old_line, new_line, "email_to line")

    with open(TARGET, "w", encoding="utf-8") as f:
        f.write(content)

    print(f"[ok] email_to updated to {NEW_EMAIL_TO}")

    try:
        ET.fromstring("<root>\n" + content + "\n</root>")
        print("[ok] XML well-formedness check passed")
    except ET.ParseError as e:
        print(f"[error] XML parse failed after edit: {e}")
        shutil.copy2(backup_path, TARGET)
        print("[recovered] restored original file from backup")
        sys.exit(1)

    print("[done] Patch applied successfully. Restart wazuh-manager to load it.")


if __name__ == "__main__":
    main()
