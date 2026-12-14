#!/bin/bash
# Usage: gt_run.sh <attack_name> <cve> <host> <account> -- <command...>
# Example: gt_run.sh printnightmare CVE-2021-34527 DC01 hari -- python3 ~/tools/printnightmare/CVE-2021-1675.py ...

ATTACK="$1"; CVE="$2"; HOST="$3"; ACCOUNT="$4"
shift 4
if [ "$1" != "--" ]; then
  echo "Usage: gt_run.sh <attack> <cve> <host> <account> -- <command...>"
  exit 1
fi
shift

LOGFILE=~/groundtruth/runs.jsonl
START=$(date -u +%FT%TZ)

echo "[gt_run] Starting $ATTACK ($CVE) at $START"
echo "[gt_run] Command: $*"

"$@"
STATUS=$?

END=$(date -u +%FT%TZ)
echo "[gt_run] Finished at $END — exit code $STATUS"

python3 -c "
import json
entry = {
    'attack': '$ATTACK',
    'cve': '$CVE',
    'start': '$START',
    'end': '$END',
    'host': '$HOST',
    'account': '$ACCOUNT',
    'exit_code': $STATUS,
    'command': '''$*'''
}
with open('$LOGFILE', 'a') as f:
    f.write(json.dumps(entry) + '\n')
"
echo "[gt_run] Logged to $LOGFILE"
