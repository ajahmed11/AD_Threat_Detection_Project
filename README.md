# AD Threat Detection - UFCE8A-30-3 Cyber Security Project

Comparative detection of four Active Directory identity attacks (AS-REP Roasting,
Kerberoasting, password spraying, DCSync) using custom Wazuh rules, packet
inspection and deep learning (LSTM, BiLSTM, LogBERT).

**Keep this repository private.** It contains lab passwords, password hashes in
attack output, an email address, and third-party exploit code.

## Layout

| Folder | Contents |
|---|---|
| `report/` | Final report (Word and PDF) |
| `rules/` | Wazuh rules and manager configuration snapshot |
| `src/` | Packet detection, fusion, MTTR and dashboard code |
| `adpipe/`, `admodel/` | Data pipeline, models, live scoring service, results |
| `scripts/` | Collection and scoring scripts |
| `groundtruth/` | Attack run logger, run records and per-run output |
| `results/`, `evidence/` | Result tables, packet captures, screenshots |
| `data/model_runs/` | Built datasets |
| `data/telemetry/` | Wazuh archives and alerts, gzip-compressed |
| `attack_tooling/` | Third-party proof-of-concept tools (see `ATTRIBUTION.md`) |
| `dev_history/`, `archive/` | Patches, earlier versions and working files |
| `docs/LAB_NOTES.md` | Original lab README |

## Using the telemetry

The `.json.gz` files must be decompressed before running the pipeline.

## Known gaps

- The Active Response script as deployed on DC01 (`disable-ad-account.ps1`) is not
  here yet. Copy it into `response/`. An earlier hardened version is inside
  `archive/github-snapshot-2026-11-15.tar.gz`.
- `rules/` is a snapshot taken before the last email-alert changes on the server.
- `dev_history/patches/patch_ar_spray.py` lets one failed logon disable an
  account. Do not apply it.
- Large originals (`*.7z`, `*.zip`, Python environments) are not included.
  Back them up separately.
