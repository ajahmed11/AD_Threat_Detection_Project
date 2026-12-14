#!/usr/bin/env python3
"""
Add <options>alert_by_email</options> to exactly the 4 rule IDs that match
the dashboard's "critical + high" severity tier:
  100510 (AS-REP Roasting, high)
  100512 (Kerberoasting burst, high)
  100514 (DCSync, critical)
  100600 (ML anomaly, high)

Leaves the 3 medium-severity rules (100511, 100513, 100515) and all 7
CVE-scope rules (100520-100526, already cancelled per project scope)
untouched and silent.

Safety: backs up local_rules.xml with a timestamp before editing. Wazuh
rule files legitimately have multiple top-level <group> elements (not a
single XML root), so standard ElementTree.parse() on the whole file
always fails even when the file is fine -- this script validates
well-formedness by wrapping the content in a temporary <root> for the
check only, then restores from backup on any failure.
"""
import re
import shutil
import sys
import time
import xml.etree.ElementTree as ET

TARGET = "local_rules.xml"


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

    # 100510: AS-REP Roasting (high) -- anchor on its unique mitre id T1558.004
    old_100510 = (
        '    <mitre>\n'
        '      <id>T1558.004</id>\n'
        '    </mitre>\n'
        '    <group>authentication_success,ad_identity_attack,</group>\n'
        '  </rule>\n'
        '\n'
        '\n'
        '  <!-- 100511: Kerberoasting -->'
    )
    new_100510 = (
        '    <mitre>\n'
        '      <id>T1558.004</id>\n'
        '    </mitre>\n'
        '    <options>alert_by_email</options>\n'
        '    <group>authentication_success,ad_identity_attack,</group>\n'
        '  </rule>\n'
        '\n'
        '\n'
        '  <!-- 100511: Kerberoasting -->'
    )
    content = must_replace(content, old_100510, new_100510, "rule 100510 block")

    # 100512: Kerberoasting burst (high) -- anchor on its unique if_matched_sid>100511
    old_100512 = (
        '    <if_matched_sid>100511</if_matched_sid>\n'
        '    <description>Multiple RC4 service ticket requests in a short window - possible Kerberoasting activity</description>\n'
        '    <mitre>\n'
        '      <id>T1558.003</id>\n'
        '    </mitre>\n'
        '    <group>ad_identity_attack,</group>'
    )
    new_100512 = (
        '    <if_matched_sid>100511</if_matched_sid>\n'
        '    <description>Multiple RC4 service ticket requests in a short window - possible Kerberoasting activity</description>\n'
        '    <mitre>\n'
        '      <id>T1558.003</id>\n'
        '    </mitre>\n'
        '    <options>alert_by_email</options>\n'
        '    <group>ad_identity_attack,</group>'
    )
    content = must_replace(content, old_100512, new_100512, "rule 100512 block")

    # 100514: DCSync (critical) -- anchor on its unique mitre id T1003.006
    old_100514 = (
        '    <mitre>\n'
        '      <id>T1003.006</id>\n'
        '    </mitre>\n'
        '    <group>ad_identity_attack,</group>'
    )
    new_100514 = (
        '    <mitre>\n'
        '      <id>T1003.006</id>\n'
        '    </mitre>\n'
        '    <options>alert_by_email</options>\n'
        '    <group>ad_identity_attack,</group>'
    )
    content = must_replace(content, old_100514, new_100514, "rule 100514 block")

    # 100600: ML anomaly (high) -- anchor on its unique single-line mitre tag
    old_100600 = (
        '    <mitre><id>T1558</id></mitre>\n'
        '  </rule>'
    )
    new_100600 = (
        '    <mitre><id>T1558</id></mitre>\n'
        '    <options>alert_by_email</options>\n'
        '  </rule>'
    )
    content = must_replace(content, old_100600, new_100600, "rule 100600 block")

    with open(TARGET, "w", encoding="utf-8") as f:
        f.write(content)

    print("[ok] all 4 rule patches applied (100510, 100512, 100514, 100600)")

    # Validate well-formedness: wrap in a temp root since Wazuh rule files
    # legitimately have multiple top-level <group> elements.
    try:
        ET.fromstring("<root>\n" + content + "\n</root>")
        print("[ok] XML well-formedness check passed")
    except ET.ParseError as e:
        print(f"[error] XML parse failed after edit: {e}")
        shutil.copy2(backup_path, TARGET)
        print("[recovered] restored original file from backup")
        sys.exit(1)

    count = content.count("<options>alert_by_email</options>")
    print(f"[info] total alert_by_email tags in file: {count} (expected 4)")
    if count != 4:
        print("[warn] unexpected count -- double-check the file manually before restarting wazuh-manager.")

    print("[done] Patch applied successfully. Restart wazuh-manager to load the new rules.")


if __name__ == "__main__":
    main()
