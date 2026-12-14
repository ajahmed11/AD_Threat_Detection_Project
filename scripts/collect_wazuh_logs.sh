#!/bin/bash

DEST="/mnt/hgfs/raw/wazuh_check_report.txt"
LOGDIR="/var/ossec/logs"

if [ ! -d "$LOGDIR" ]; then
    echo "ERROR: Wazuh log directory not found: $LOGDIR"
    exit 1
fi

if [ ! -d "$(dirname "$DEST")" ]; then
    echo "ERROR: Destination directory not found: $(dirname "$DEST")"
    exit 1
fi

# Avoid including the output file in the collection.
TMP=$(mktemp)

{
    echo "============================================================"
    echo "WAZUH LOG COLLECTION REPORT"
    echo "Generated: $(date -Is)"
    echo "Source: $LOGDIR"
    echo "============================================================"

    find "$LOGDIR" -type f -print0 |
    while IFS= read -r -d '' file; do
        # Skip the destination if it is located inside the source tree.
        [ "$file" = "$DEST" ] && continue

        echo
        echo "============================================================"
        echo "FILE: $file"
        echo "============================================================"

        if [ -r "$file" ]; then
            cat -- "$file"
        else
            echo "[ERROR: File could not be read]"
        fi
    done
} > "$TMP"

if cat "$TMP" > "$DEST"; then
    echo "Log collection completed."
    echo "Destination: $DEST"
    ls -lh "$DEST"
    wc -l "$DEST"
else
    echo "ERROR: Failed to write destination."
    rm -f "$TMP"
    exit 1
fi

rm -f "$TMP"
