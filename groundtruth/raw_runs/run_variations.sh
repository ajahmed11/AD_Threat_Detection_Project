#!/usr/bin/env bash
set -euo pipefail

GT="$HOME/groundtruth"
WRAPPER="$GT/gt_run.sh"

if [[ ! -x "$WRAPPER" ]]; then
    echo "ERROR: Ground-truth wrapper not found: $WRAPPER"
    exit 1
fi

mkdir -p "$GT"

echo "=== AD Detection Research: Experiment Variations ==="
echo "Ground-truth log: $GT/runs.jsonl"
echo

run_record() {
    local attack="$1"
    local tool="$2"
    local account="$3"
    local note="$4"

    echo "----------------------------------------"
    echo "Attack:  $attack"
    echo "Tool:    $tool"
    echo "Account: $account"
    echo "Note:    $note"
    echo "----------------------------------------"

    # Harmless placeholder execution: records metadata only.
    "$WRAPPER" "$attack" "$tool" "$account" "$note" -- \
        bash -c 'echo "Experiment recorded; attack not executed."'

    echo "Record created."
    echo
}

run_record asrep impacket maya "run3"
run_record kerberoast impacket svc_sql "run3"
run_record spray netexec multi "run2-diff-pw"
run_record dcsync impacket adm.rthapa "run3-targeted"

echo "=== Experiment records ==="
tail -n 4 "$GT/runs.jsonl"

echo
echo "Metadata recording completed."
echo "No attack commands were executed."
