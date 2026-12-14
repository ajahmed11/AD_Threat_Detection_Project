#!/usr/bin/env python3
"""
Enable Wazuh's native email_notification in /var/ossec/etc/ossec.conf's
main <global> block, pointed at the local debug-SMTP sink (no internet
required, since the lab is air-gapped):
  email_notification: no  -> yes
  smtp_server:         smtp.example.wazuh.com -> localhost
  email_from:          wazuh@example.wazuh.com -> wazuh@ad-soc.local
  email_to:            recipient@example.wazuh.com -> analyst@ad-soc.local

There is a SECOND, unrelated <global> block further down in ossec.conf
(inside <active-response>, holding only <white_list> entries) -- this
script's anchor is the full first block's distinctive content
(jsonout_output ... email_log_source), so it cannot match that second
block. It edits ossec.conf in place with a timestamped backup, and
restores from backup if the expected anchor isn't found exactly once.
"""
import shutil
import sys
import time
import xml.etree.ElementTree as ET

TARGET = "ossec.conf"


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

    old_block = (
        '    <jsonout_output>yes</jsonout_output>\n'
        '    <alerts_log>yes</alerts_log>\n'
        '    <logall>yes</logall>\n'
        '    <logall_json>yes</logall_json>\n'
        '    <email_notification>no</email_notification>\n'
        '    <smtp_server>smtp.example.wazuh.com</smtp_server>\n'
        '    <email_from>wazuh@example.wazuh.com</email_from>\n'
        '    <email_to>recipient@example.wazuh.com</email_to>\n'
        '    <email_maxperhour>12</email_maxperhour>\n'
        '    <email_log_source>alerts.log</email_log_source>'
    )
    new_block = (
        '    <jsonout_output>yes</jsonout_output>\n'
        '    <alerts_log>yes</alerts_log>\n'
        '    <logall>yes</logall>\n'
        '    <logall_json>yes</logall_json>\n'
        '    <email_notification>yes</email_notification>\n'
        '    <smtp_server>localhost</smtp_server>\n'
        '    <email_from>wazuh@ad-soc.local</email_from>\n'
        '    <email_to>analyst@ad-soc.local</email_to>\n'
        '    <email_maxperhour>12</email_maxperhour>\n'
        '    <email_log_source>alerts.log</email_log_source>'
    )
    content = must_replace(content, old_block, new_block, "main <global> email block")

    with open(TARGET, "w", encoding="utf-8") as f:
        f.write(content)

    print("[ok] email_notification enabled, smtp_server/email_from/email_to pointed at local sink")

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
