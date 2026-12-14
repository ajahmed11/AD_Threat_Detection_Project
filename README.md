<div align="center">

# AD Threat Detection Lab

**A Comparative Multi-Source Framework for Active Directory Threat Detection and Response**

Custom rule-based SIEM · Network packet inspection · Deep learning (LSTM / BiLSTM / LogBERT)  
scored against the same labelled attack traffic, then fused into one automated containment pipeline.

![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![PyTorch](https://img.shields.io/badge/PyTorch-Sequence%20Models-ee4c2c)
![Flask](https://img.shields.io/badge/Flask-Live%20SOC%20UI-lightgrey)
![Wazuh](https://img.shields.io/badge/Wazuh-SIEM%20%2B%20Active%20Response-00a9e0)
![Windows Server](https://img.shields.io/badge/Windows%20Server-2022%20AD-0078d6)
![Kali Linux](https://img.shields.io/badge/Kali%20Linux-Adversary%20Emulation-557c94)

*Final-year Cyber Security & Digital Forensics project · UWE Bristol · Module UFCE8A-30-3*  
*CyBOK primary KA: Security Operations & Incident Management · secondary: Authentication, Authorisation & Accountability*

</div>

---

## Contents

- [Why this project exists](#why-this-project-exists)
- [Lab architecture](#lab-architecture)
- [Headline results](#headline-results)
- [Research questions](#research-questions)
- [Dataset](#dataset)
- [Detection rules](#detection-rules)
- [Repository layout](#repository-layout)
- [Pipeline, step by step](#pipeline-step-by-step)
- [Setup & quickstart](#setup--quickstart)
- [Scope & limitations](#scope--limitations)
- [Attribution & ethics](#attribution--ethics)

---

## Why this project exists

Most student SIEM projects stop at *"I wrote some detection rules."* This framework asks a sharper question: **given the same attack traffic, which detection approach actually catches it — and how do you combine them so the weaknesses of one are covered by the strengths of another?**

Three independent sources are built, instrumented, and scored against one shared ground truth:

1. **Custom Wazuh / SIGMA rules** — deterministic, explainable, fast host-level detection.
2. **Network packet inspection (`tshark` / Wireshark)** — a second, host-independent vantage point.
3. **Deep learning anomaly detection (`LSTM`, `BiLSTM`, `LogBERT`)** — trained benign-only to surface behavioural sequence anomalies for attacks without handcrafted signatures.

Every attack execution is wrapped by an independent ground-truth logger (`groundtruth/gt_run.sh`) recording start time, end time, exit code, and exact command — completely decoupled from what any detector reports. Nothing is graded on its own say-so.

---

## Lab architecture

```mermaid
flowchart LR
    subgraph attacker["Kali Linux — Attacker Node"]
        A1["Impacket / NetExec<br/>Atomic Red Team"]
        A2["gt_run.sh<br/>ground-truth logger"]
    end

    subgraph dc["Windows Server 2022 — Domain Controller (DC01)"]
        D1["Advanced Audit Policy"]
        D2["Sysmon v14"]
        D3["tshark / Wireshark capture"]
    end

    subgraph siem["Ubuntu 22.04 — wazuh-siem"]
        S1["Wazuh Manager + OpenSearch<br/>Custom SIGMA/XML rules"]
        S2["PyTorch LSTM / BiLSTM / LogBERT<br/>served live as rule 100600"]
        S3["Score fusion<br/>any-of / majority-vote"]
        S4["PowerShell Active Response<br/>Disable-ADAccount"]
        S5["Live Flask SOC dashboard"]
    end

    A1 -->|real attack + benign telemetry| D1
    A2 -.->|ground truth: start/end/exit code| S3
    D1 --> S1
    D2 --> S1
    D3 -->|packet-level signals| S3
    S1 --> S3
    S2 --> S3
    S3 -->|high-confidence decision| S4
    S1 --> S5
    S2 --> S5
    S3 --> S5
    S4 --> S5
```

---

## Headline results

All figures are derived directly from the project's lab runs — the scoring scripts and raw evidence live under `results/` and `groundtruth/`.

### 1. Wazuh rule-based baseline

Per-attack recall and precision scored over the full frozen evaluation set (`results/wazuh_runs_final.csv`):

| Attack | Rules Evaluated | Recall | Precision | Runs Scored |
| :--- | :--- | :---: | :---: | :---: |
| **Kerberoasting** | `100511`, `100512` | **88.2%** | `1.00` | `17` |
| **AS-REP Roasting** | `100510` | **64.3%** | `0.64` | `28` |
| **DCSync** | `100514` | **62.1%** | `0.60` | `29` |
| **Password Spraying** | `100513`, `100515` | **45.0%** | `0.47` | `20` |
| *Wazuh stock ruleset (baseline)* | *Out-of-the-box* | *0 – 3.6%* | *—* | *—* |

Custom detection rules elevate recall from near zero to **45.0–88.2%** without introducing false-positive alert fatigue on benign domain traffic.

### 2. Deep learning anomaly detectors (trained benign-only)

`LSTM`, `BiLSTM`, and `LogBERT` were each trained exclusively on benign log-key sequences (`~94%` of total windows) and scored as masked-prediction anomaly detectors (`admodel/`):

| Model | Offline ROC-AUC | Latency — Single / Batched (ms) | Parameters | Throughput (windows/s) | Live Stream Behaviour |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **LSTM** *(unidirectional, DeepLog-style)* | `0.62` | `1.69 / 0.76` | `250,145` | `1,862` | Active (`thr 11.064`) — triggers on burst sequences |
| **BiLSTM** *(bidirectional recurrence)* | `0.62` | `5.59 / 3.20` | `625,057` | `730` | Active (`thr 9.728`) — matches LSTM ROC-AUC at 2.5x params |
| **LogBERT** *(masked log-key Transformer)* | **0.65** | `3.47 / 1.23` | **112,545** | `1,651` | Best offline ROC-AUC & lowest FP rate; conservative live cutoff (`11.021`) |

<details>
<summary>Resource footprint during sustained inference (CPU-only, 16 logical cores)</summary>
<br>

| Model | Peak RSS Delta | Baseline RSS |
| :--- | :---: | :---: |
| **LSTM** | `119.6 MB` | `~318 MB` |
| **BiLSTM** | `187.3 MB` | `~320 MB` |
| **LogBERT** | `142.3 MB` | `~322 MB` |

Measured one-process-per-model to avoid shared-process memory confounding. All three saturate roughly half of host CPU under sustained load — latency and memory footprint are the primary operational discriminators.

</details>

> **Why DL trails rules & fusion:** Because the dataset is ~94% benign with too few labelled attack runs for balanced supervised training, all three deep models operate as unsupervised/benign-only anomaly detectors. Consequently, they trail deterministic rules and multi-source fusion in raw recall — an expected structural trade-off rather than a tuning failure.

### 3. Multi-source fusion (Wazuh + packet inspection)

Run-level validation combining Wazuh host telemetry and `tshark`/Wireshark packet inspection per attack run (`results/fusion_runs_final.csv`):

| AS-REP Roasting | Kerberoasting | Password Spraying | DCSync | Total | Metrics |
| :---: | :---: | :---: | :---: | :---: | :--- |
| `4 / 4` | `5 / 5` | `5 / 5` | `5 / 5` | **19 / 19** | **Precision `1.00` · Recall `1.00` · F1 `1.00` · FPR `0.00`** |

DCSync is RPC-sealed at the opnum level, making Wazuh host telemetry (rule `100514` / Event `4662`) the authoritative detector; however, the packet pipeline independently confirms every DCSync execution via the visible cleartext `DRSUAPI` RPC bind/alter-context negotiation (`~0.24 s`).

### 4. Automated containment (Active Response)

Three high-confidence rules trigger a PowerShell Active Response script calling `Disable-ADAccount`, validated live end-to-end (`real attack fires -> rule matches -> account disabled in AD`, verified via `Get-ADUser`):

| Rule ID | Attack | Mean Time to Containment (MTTR) | Observed Range |
| :---: | :--- | :---: | :---: |
| `100510` | **AS-REP Roasting** | **2.69 s** | `1.09 – 4.57 s` (`n = 18`) |
| `100512` | **Kerberoasting (burst)** | **1.46 s** | — |
| `100514` | **DCSync** | **3.61 s** | `1.06 – 6.41 s` (`n = 12`) |

Raw timing logs are archived in `results/mttr_timings/`. Password spraying (`100513` / `100515`) is intentionally excluded from automated account lockout (see [Scope & limitations](#scope--limitations)).

---

## Research questions

| # | Research Question | Answered By |
| :---: | :--- | :--- |
| **RQ1** | How well do custom rule-based SIEM detections perform against real AD identity attacks? | **Wazuh rule-based baseline** — raises recall from `0–3.6%` to `45.0–88.2%` across core attacks. |
| **RQ2** | Does bidirectional context (`BiLSTM`) improve on a unidirectional sequence model (`LSTM`)? | **DL anomaly detectors** — **no**; `BiLSTM` matches `LSTM` ROC-AUC (`0.62`) while requiring `2.5x` parameters and `>3x` single-window latency. |
| **RQ3** | Does a transformer-based approach (`LogBERT`) outperform recurrent models? | **DL anomaly detectors** — **yes, modestly** (`0.65` vs. `0.62` ROC-AUC), using less than one-fifth of `BiLSTM`'s parameter count (`112,545`). |
| **RQ4** | What is the operational cost of detection and response (latency, memory, MTTR)? | **Resource footprint + Active Response** — sub-4 ms inference latency and `1.46–3.61 s` mean containment time. |

---

## Dataset

Constructed leak-free from frozen Wazuh archives (`adpipe/`): **entire attack runs** (not overlapping windows) are assigned to a single split so no attack execution ever spans train and test partitions; benign traffic is split by contiguous time blocks per host.

| Split | Windows (`seq_len = 20`) | Attack Windows | Benign Windows | Total Events |
| :--- | :---: | :---: | :---: | :---: |
| **Train** | `1,058` | `61` | `997` | `11,080` |
| **Validation** | `227` | `23` | `204` | `2,345` |
| **Test** | `192` | `13` | `179` | `2,379` |

- **Vocabulary size:** `96` discrete log-keys (`Event ID + Logon Type + Ticket Encryption + Pre-Auth + Status Class`), built strictly from the training split; unseen keys at test/inference time map to `<unk>`.

<details>
<summary>Window-size ablation (w10 / w20 / w30) — robustness check for RQ2/RQ3</summary>
<br>

| Window Size | Train Windows | Train Attack Windows | Val Windows | Test Windows |
| :---: | :---: | :---: | :---: | :---: |
| `10` | `2,161` | `123` | `461` | `427` |
| `20` *(primary)* | `1,058` | `61` | `227` | `192` |
| `30` | `691` | `39` | `149` | `119` |

Vocabulary size remains stable at `96` across all three window sizes — the log-key alphabet is invariant; only temporal context length changes.

</details>

---

## Detection rules

| Rule ID | Detects | Scope | MITRE ATT&CK |
| :---: | :--- | :---: | :---: |
| `100510` | AS-REP Roasting (`4768` pre-auth type `0`, RC4 `0x17`) | Core-4 | `T1558.004` |
| `100511` | Kerberoasting — single suspicious TGS request (`4769`, RC4 `0x17`) | Core-4 | `T1558.003` |
| `100512` | Kerberoasting — burst detection (`3+` requests within `60s`) | Core-4 | `T1558.003` |
| `100513` | Password Spraying — failed logons (`4625`) across distinct accounts | Core-4 | `T1110.003` |
| `100514` | DCSync — Directory Replication Service access (`4662`) | Core-4 | `T1003.006` |
| `100515` | Password Spraying — burst failed logons (`4625`) from single source IP | Core-4 | `T1110.003` |
| `100520` | Zerologon (`CVE-2020-1472`) — anomalous Netlogon / computer password event | Case Study | `T1210` |
| `100521` | PrintNightmare (`CVE-2021-34527`) — suspicious `spoolsv.exe` child process | Case Study | `T1068` |
| `100522` | PrintNightmare (`CVE-2021-34527`) — untrusted spooler driver/DLL load | Case Study | `T1068` |
| `100523` | noPac (`CVE-2021-42278`) — machine account creation precondition (`4741`) | Case Study | `T1078` |
| `100524` | noPac (`CVE-2021-42278`) — `sAMAccountName` trailing `$` removal (`4781`) | Case Study | `T1078` |
| `100525` | PetitPotam (`CVE-2021-36942`) — MS-EFSRPC named-pipe coercion (`Sysmon 17/18`) | Case Study | `T1187` |
| `100526` | Remote RPC named-pipe access (`5145` / `\lsarpc` / `\efsrpc`) | Case Study | `T1021.002` |
| `100600` | ML Sequence Anomaly (`LSTM` / `BiLSTM` / `LogBERT` live inference) | ML Fusion | `T1558` |

> Rules `100520–100526` cover CVE-based exploits evaluated as a patched-baseline feasibility case study; all quantitative benchmark tables above are scored strictly against the **core-4** identity attacks (`100510–100515`).

---

## Repository layout

```text
AD_Threat_Detection_Lab/
├── admodel/           # PyTorch LSTM, BiLSTM & LogBERT training, evaluation, ablation & serving
├── adpipe/            # Raw Wazuh archive parser -> leak-free labelled log-key sequence windows
├── attack_tooling/    # Third-party PoCs for attack traffic generation (see ATTRIBUTION.md)
├── dev_history/       # Earlier dashboard iterations retained for engineering audit trail
├── docs/              # Lab setup notes, architecture references, and rule documentation
├── evidence/          # Packet captures (.pcapng) recorded during attack runs
├── groundtruth/       # gt_run.sh ground-truth logger and per-run JSONL execution manifests
├── results/           # Wazuh/fusion CSVs, ML score exports, and MTTR containment timings
├── rules/             # Custom Wazuh local_rules.xml and ossec.conf.snapshot
├── scripts/           # Lab maintenance, log collection, and Wazuh health-check utilities
└── src/
    ├── dashboard/     # Live Flask SOC dashboard (dashboard_final.py)
    ├── detection/     # Offline Wazuh/PCAP scorers (score_wazuh_runs.py, packet_detect.py, compute_mttr.py)
    └── utils/         # Multi-source score fusion logic (fuse.py)
```

---

## Pipeline, step by step

```mermaid
sequenceDiagram
    participant Kali as Kali (Attacker)
    participant DC as DC01 (Domain Controller)
    participant Wazuh as wazuh-siem
    participant ML as ML Engine (Rule 100600)
    participant AR as Active Response
    participant Dash as SOC Dashboard

    Kali->>DC: Execute attack (gt_run.sh logs ground truth)
    DC->>Wazuh: Sysmon + Windows Event Log telemetry
    DC->>Wazuh: Packet capture (tshark)
    Wazuh->>Wazuh: Custom rule match (100510–100526)
    Wazuh->>ML: Live log-key window
    ML->>Wazuh: Anomaly score vs. threshold -> rule 100600
    Wazuh->>Wazuh: Fuse rule + ML + packet signal
    Wazuh->>AR: High-confidence decision (100510 / 100512 / 100514)
    AR->>DC: Disable-ADAccount
    Wazuh->>Dash: Live alert feed, model curves, containment status
```

1. **Attack & benign traffic generation** — `attack_tooling/` and a scheduled benign user-activity generator produce realistic AD telemetry side by side; every attack run is wrapped by `groundtruth/gt_run.sh`.
2. **Multi-source detection** — Wazuh (`rules/local_rules.xml`) evaluates host events in real time; `src/detection/score_wazuh_runs.py` and `src/detection/packet_detect.py` score archived logs and `.pcapng` traces; `src/utils/fuse.py` merges both vantage points at run level.
3. **Deep sequence pipeline** — `adpipe/` converts raw Wazuh archives into leak-free log-key windows; `admodel/` trains `LSTM`, `BiLSTM`, and `LogBERT` on benign sequences and feeds live anomaly alerts back into Wazuh as rule `100600`.
4. **Live SOC dashboard** — `src/dashboard/dashboard_final.py` serves a zero-CDN Flask console displaying real-time anomaly score curves, rule/ML alert feeds, and offline test-set benchmarks.
5. **Automated containment** — PowerShell Active Response disables compromised accounts via `Disable-ADAccount` when rules `100510`, `100512`, or `100514` fire, with MTTR measured by `src/detection/compute_mttr.py`.

---

## Setup & quickstart

### 1. Environment setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

> **Note:** `admodel/` training requires Python 3.11 or 3.12 with PyTorch installed (see `admodel/README.md` for CPU/CUDA wheel selection).

### 2. Launch the live SOC dashboard (on `wazuh-siem`)

```bash
sudo python3 src/dashboard/dashboard_final.py \
  --alerts-file /var/ossec/logs/alerts/alerts.json \
  --ossec-conf /var/ossec/etc/ossec.conf \
  --rules-file /var/ossec/etc/rules/local_rules.xml \
  --mail-capture /var/mail/root \
  --port 5000
```

Open `http://<wazuh-siem-ip>:5000` from any host on the lab subnet.

### 3. Reproduce the ML sequence benchmark

```bash
python adpipe/run.py        # Builds leak-free windows.npz + vocab.json from raw Wazuh archives
python admodel/run_all.py   # Trains LSTM, BiLSTM, and LogBERT across 3 seeds -> admodel/results/results.json
```

---

## Scope & limitations

- **Evaluation scope & CVE feasibility case study:** Quantitative headline metrics evaluate the **core-4** identity attacks (`AS-REP Roasting`, `Kerberoasting`, `Password Spraying`, `DCSync`). Four CVE-based exploits (`Zerologon`, `PrintNightmare`, `noPac`, `PetitPotam`) were tested against a patched Windows Server 2022 DC: `Zerologon` and `PrintNightmare` are blocked at the installed OS build level, `noPac` triggers only early machine-account rename telemetry (`100524`), and `PetitPotam` successfully coerces outbound authentication (`100525`) while hardcoded machine-account SMB signing blocks the downstream LDAP relay. These are retained as a realistic defense-in-depth case study.
- **Encrypted RPC visibility in DCSync:** `DRSUAPI` replication calls are RPC-sealed at the opnum level, making host telemetry (`100514` / Event `4662`) essential; network packet inspection still provides a reliable secondary signal via cleartext RPC bind/alter-context negotiation.
- **Password spraying containment exclusion:** Automated account disabling (`Disable-ADAccount`) is intentionally restricted to single-target compromise rules (`100510`, `100512`, `100514`). Auto-disabling accounts during a multi-user spray (`100513` / `100515`) would enable adversary-triggered denial of service against legitimate domain users.
- **Benign-only DL training & live threshold calibration:** Because `~94%` of windows are benign, deep models are formulated as benign-only anomaly detectors, bounding their recall relative to deterministic rules. Additionally, static anomaly cutoffs calibrated on offline windows (`11.021` for `LogBERT`) can behave conservatively during short live burst windows compared to `LSTM` (`11.064`) and `BiLSTM` (`9.728`).
- **Time synchronisation:** Maintaining tight clock alignment across `Kali`, `DC01`, and `wazuh-siem` (`chrony` / `w32tm`) is required for accurate ground-truth window alignment and sub-second MTTR measurement.

---

## Attribution & ethics

- `attack_tooling/` contains third-party proof-of-concept tools used strictly within an isolated, offline VMware lab environment for academic evaluation (see `attack_tooling/ATTRIBUTION.md`). None of these exploit tools were authored by this project, and they must never be used against systems without explicit authorization.
- `.gitignore` excludes large raw Wazuh archive dumps, compiled exploit binaries, and `.pt` model checkpoints.
- `rules/local_rules.xml` and `rules/ossec.conf.snapshot` represent point-in-time snapshots from `wazuh-siem`.

---

## License

See [LICENSE](LICENSE) for full terms.
