#!/usr/bin/env bash
# Copy this server's project files and logs into the repository under server/.
# Usage:  sudo bash scripts/collect_server.sh
set -uo pipefail

REPO="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
ROOT="${ROOT:-}"                      # only used for testing
OSSEC="${ROOT}/var/ossec"
OUT="$REPO/server"

[ -r "$OSSEC/etc/ossec.conf" ] || { echo "Cannot read $OSSEC/etc/ossec.conf - run with sudo."; exit 1; }
[ -e "$OUT" ] && { echo "$OUT already exists. Rename it first."; exit 1; }
mkdir -p "$OUT"/{wazuh,adserve,home,logs,system}

# never copy credentials, keys, environments or large bundles
EXCLUDES=(--exclude=venv --exclude=.venv --exclude=pylibs --exclude=site-packages
  --exclude=__pycache__ --exclude=.git --exclude=.ssh --exclude='*.pem' --exclude='*.key'
  --exclude=client.keys --exclude=authd.pass --exclude='sasl_passwd*' --exclude='.git-credentials'
  --exclude='*_history' --exclude='*.7z' --exclude='*.zip' --exclude='ad-detection-repo')

copy_tree() {  # copy_tree <source dir> <destination dir>
  [ -d "$1" ] || { echo "skip (not found): $1"; return; }
  mkdir -p "$2"; tar -C "$1" "${EXCLUDES[@]}" -cf - . | tar -C "$2" --no-same-owner -xf -
}

# --- Wazuh configuration, with secret values blanked ---
sed -E 's#<(key|password|api_key|hook_url)>[^<]+</\1>#<\1>REDACTED</\1>#g' \
  "$OSSEC/etc/ossec.conf" > "$OUT/wazuh/ossec.conf"
copy_tree "$OSSEC/etc/rules"    "$OUT/wazuh/rules"
copy_tree "$OSSEC/etc/decoders" "$OUT/wazuh/decoders"

# --- ML service and project code ---
copy_tree "${ROOT}/opt/adserve"            "$OUT/adserve"
for h in "${ROOT}"/root "${ROOT}"/home/*; do
  for d in AD_Threat_Detection export groundtruth; do
    [ -d "$h/$d" ] && copy_tree "$h/$d" "$OUT/home/$(basename "$h")/$d" && echo "copied: ${h#"$ROOT"}/$d"
  done
done
cp "${ROOT}"/etc/systemd/system/adserve*.service "$OUT/system/" 2>/dev/null

# --- logs: compress everything ---
gz() {  # gz <file> <path under logs/>
  [ -s "$1" ] || return 0      # an empty source must not overwrite a good copy
  local dst="$OUT/logs/$2"; mkdir -p "$(dirname "$dst")"
  case "$1" in *.gz) cp "$1" "$dst" ;; *) gzip -c "$1" > "$dst.gz" ;; esac
}
for kind in alerts archives; do
  while IFS= read -r f; do gz "$f" "$kind/${f#"$OSSEC/logs/$kind/"}"; done \
    < <(find "$OSSEC/logs/$kind" -type f \( -name '*.json' -o -name '*.json.gz' \) 2>/dev/null)
done
gz "$OSSEC/logs/ossec.log"            ossec.log
gz "$OSSEC/logs/active-responses.log" manager-active-responses.log
gz "$OSSEC/logs/ml/anomalies.json"    ml/anomalies.json
gz "${ROOT}/var/log/mail.log"         mail.log
gz "${ROOT}/var/mail/root"            mail-capture.mbox

# --- remove anything that looks like a real credential ---
grep -rlIE 'BEGIN [A-Z ]*PRIVATE KEY|ghp_[A-Za-z0-9]{20}|github_pat_|\]:(587|465)[[:space:]]+[^[:space:]:]+:' "$OUT" 2>/dev/null |
while IFS= read -r f; do echo "REMOVED (looks like a credential): ${f#"$REPO/"}"; rm -f "$f"; done

echo; echo "Check these by eye - they mention a password or secret:"
grep -rliIE '(app_?pass(word)?|smtp_pass|api_?key|secret|token)[[:space:]]*[=:]' "$OUT/home" "$OUT/adserve" "$OUT/system" 2>/dev/null | sed "s#^$REPO/#  #"

# --- GitHub rejects files of 100 MB or more: split them ---
find "$OUT" -type f -size +95M | while IFS= read -r f; do
  split -b 90M "$f" "$f.part-" && rm "$f" && echo "Split: ${f#"$REPO/"}"
done

[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER": "$OUT" 2>/dev/null
echo; du -sh "$OUT"/*; echo "Done. Review $OUT, then commit."
