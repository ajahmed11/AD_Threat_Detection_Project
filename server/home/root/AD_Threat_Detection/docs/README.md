# AD Threat Detection — Manager-side archive

Organized copy for the report/viva. Live, in-service originals are untouched:
- /var/ossec/etc/rules/local_rules.xml   (loaded by wazuh-analysisd)
- /var/ossec/etc/ossec.conf              (loaded by the manager)
- /opt/adserve/                          (systemd unit adserve.service points here)
- /var/ossec/logs/ml/anomalies.json      (live, growing log)

## Contents
- rules/local_rules.xml           — snapshot of the custom detection rules
- rules/ossec.conf.snapshot       — snapshot of the manager config (ml localfile block)
- ml/anomalies.json.snapshot      — ML alert log as of this archive date
- ml/*meta.json                  — per-model bundle metadata (threshold, sha256, vocab)
- evidence/*.jsonl                — ground-truth and alert evidence files
- scripts/score_petitpotam.py     — PetitPotam case-study scorer

## Additional evidence (added 2026-11-28)
- evidence/ml_live_scores_2026-11-24_INVALID_manager_off.csv
    SUPERSEDED - 65 runs, 0 alerts. The manager VM was off during this batch,
    so no archives existed for the scoring window. Kept as methodology evidence
    only; do not cite as a live-ML result. A corrected run is pending.
- evidence/wazuh_scores.csv, wazuh_scores_clean.csv
    Historical rule-scoring runs (see cyber-security-project notes for which
    figures are superseded vs current).
- evidence/dcsync_retest_alerts_slim.jsonl
    Slim alert export from the DCSync retest (2026-11-24).
- scripts/
    Supporting scoring/analysis scripts used during the project.
- data/groundtruth, data/kali_logs, data/project, data/offline_packages, data/rules_aside
    Small supporting data/config folders copied as-is.

## Not archived here
- ~/export/ (65MB raw archive exports from the Oct 12/17 collection days)
    Left in place, not copied. These are the pre-cleaning exports of the days
    excluded from the dataset (unlabelled attacks would contaminate the benign
    class). The cleaned, in-scope archives live on the laptop at
    data/raw/archives_clean/. Reference only if auditing the exclusion decision.
