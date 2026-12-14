#!/usr/bin/env bash
# gt_run.sh <attack> <tool> <target_account> <note> -- <command...>
# Appends one JSON line per run to ~/groundtruth/runs.jsonl, then pushes
# that same line to wazuh-siem so the dataset there stays in sync
# automatically, without a manual scp step.
set -euo pipefail
mkdir -p ~/groundtruth
attack="$1"; tool="$2"; acct="$3"; note="$4"; shift 5   # skips the literal "--"

run_id="$(date -u +%Y%m%dT%H%M%SZ)-${attack}-$RANDOM"
start="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
"$@" > ~/groundtruth/"$run_id".out 2>&1 || true
end="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"

printf '{"run_id":"%s","attack":"%s","tool":"%s","src":"192.168.100.50","account":"%s","start":"%s","end":"%s","note":"%s"}\n' \
  "$run_id" "$attack" "$tool" "$acct" "$start" "$end" "$note" >> ~/groundtruth/runs.jsonl

# Best-effort push of just the newest line to wazuh-siem. Never blocks or
# fails the run itself: if wazuh-siem is unreachable, the local file still
# has the record and you can re-sync it later.
ssh -i ~/.ssh/wazuh_push -o StrictHostKeyChecking=no -o ConnectTimeout=5 \
  ajaj@192.168.100.70 \
    "cat >> /home/ajaj/groundtruth/runs_core4.jsonl" <<< "$(tail -n 1 ~/groundtruth/runs.jsonl)" \
