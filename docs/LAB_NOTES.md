# AD Threat Detection Lab

**A Comparative Multi-Source Framework for Active Directory Threat Detection
and Response: Evaluating Custom Rule-Based SIEM, Network Packet Inspection,
and Deep Learning Architectures (LSTM/BiLSTM vs. LogBERT)**

Final-year Cyber Security & Digital Forensics project (UWE Bristol,
UFCE8A-30-3). A fully isolated Active Directory lab (one domain controller,
two clients, an attacker host, a Wazuh SIEM) is used to generate labelled AD
identity-attack traffic (AS-REP Roasting, Kerberoasting, DCSync, password
spraying, Zerologon/PrintNightmare/noPac/PetitPotam preconditions) and
benign traffic side by side, then compares three detection approaches on
the same data: custom Wazuh/SIGMA rules, and LSTM/BiLSTM/LogBERT anomaly
detectors trained on benign log-key sequences.

## Repository layout

```
src/dashboard/       Live Flask detection dashboard (real-time alerts, email status, ML scores)
src/detection/       Packet-capture & Wazuh-log scoring scripts
src/utils/           Supporting utilities (timing extraction, score fusion)
rules/               Custom Wazuh detection rules (local_rules.xml) + an ossec.conf reference snapshot
scripts/             Lab build/maintenance scripts (log collection, Kerberos dataset prep, Wazuh health checks)
adpipe/              Data pipeline: raw Wazuh archives -> labelled log-key windows (windows.npz, vocab.json)
admodel/             LSTM / BiLSTM / LogBERT training, evaluation and serving bundles
attack_tooling/      Third-party exploit PoCs used to generate attack traffic (see ATTRIBUTION.md - not authored by me)
groundtruth/         Ground-truth attack run logger + raw per-run captures (timestamps, exit codes, commands)
results/             Detection/fusion CSVs, ML score exports, MTTR timing data, ML output snapshots
evidence/            Packet captures (.pcapng) from attack runs
docs/                Supporting notes carried over from the working lab folder
dev_history/         Earlier dashboard iterations, UI patch scripts and theme experiments kept for the project log
```

## Detection rules (`rules/local_rules.xml`)

| Rule ID | Detects | MITRE |
| --- | --- | --- |
| 100510 | AS-REP Roasting | T1558.004 |
| 100511 / 100512 | Kerberoasting / repeated RC4 ticket requests | T1558.003 |
| 100514 | DCSync | T1003.006 |
| 100515 | Password spraying | T1110.003 |
| 100520 | Zerologon-related Netlogon event | T1210 |
| 100521 | PrintNightmare (suspicious spoolsv child process) | T1068 |
| 100523 / 100524 | noPac preconditions | T1078 |
| 100525 / 100526 | PetitPotam / remote RPC named-pipe access | T1187 / T1021.002 |
| 100600 | ML anomaly (LSTM/BiLSTM/LogBERT ensemble) | T1558 |

## Pipeline

1. **Attack + benign generation** - `attack_tooling/` (third-party PoCs) and the domain's own benign-activity generator produce real AD telemetry; every attack run is wrapped by `groundtruth/gt_run.sh` so start/end time, exit code and command are logged for ground truth.
2. **Detection** - Wazuh (`rules/local_rules.xml`) scores events in real time; `src/detection/score_wazuh_runs.py` and `src/detection/packet_detect.py` score archived runs and packet captures offline.
3. **ML pipeline** - `adpipe/` turns raw Wazuh archives into labelled log-key windows; `admodel/` trains LSTM/BiLSTM/LogBERT as benign-only anomaly detectors and serves them back into Wazuh as rule 100600.
4. **Dashboard** - `src/dashboard/dashboard.py` is the live Flask dashboard: alert queue, email-eligible-rule status (with real captured sent-mail content), overview KPIs/charts, model monitor.
5. **Evaluation** - `results/` and `src/detection/compute_mttr.py` produce the comparative precision/recall/F1/FPR/latency and mean-time-to-containment figures used in the written report.

## Setup

```bash
python -m venv .venv && source .venv/bin/activate   # Linux/WSL, for the dashboard + adpipe
pip install -r requirements.txt

# admodel training needs a separate Python 3.11/3.12 env (PyTorch has no 3.14 wheels yet) - see admodel/README.md
```

Run the dashboard (expects a live Wazuh install):
```bash
python src/dashboard/dashboard.py \
  --alerts-file /var/ossec/logs/alerts/alerts.json \
  --ossec-conf /var/ossec/etc/ossec.conf \
  --rules-file /var/ossec/etc/rules/local_rules.xml \
  --mail-capture /var/mail/root \
  --port 5000
```

## Notes before pushing

- `attack_tooling/` contains real exploit code for publicly known CVEs. It is kept here only for lab reproducibility (see `attack_tooling/ATTRIBUTION.md`) - consider whether this repository should be **private** rather than public before pushing, and whether your supervisor is fine with it being public either way.
- `.gitignore` excludes large/regenerable Wazuh log dumps, compiled build artifacts under `attack_tooling/`, and model weight files - none of those were moved into this folder in the first place.
- `rules/local_rules.xml` and `rules/ossec.conf.snapshot` are a snapshot taken before the most recent email-alert tagging changes on the live `wazuh-siem` host; re-sync them from the VM before submission if you want the repo to match the current live configuration exactly.
