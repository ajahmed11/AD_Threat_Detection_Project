# AD identity-attack ML dataset pipeline

Turns your frozen Wazuh archives + ground-truth runs into leak-free sequence windows
for the LSTM / BiLSTM / LogBERT models. Run this on the laptop (RTX 3070 box).

## 1. Install
```
pip install pandas numpy pyarrow
```

## 2. Point it at the shared folder
Edit the single `RAW_DIR` line at the top of `src/config.py` to the path where the
VMware share (`/mnt/hgfs/raw`) appears on the laptop, e.g. `Z:\raw` or
`\\vmware-host\Shared Folders\raw`.

It expects, under that folder:

- `archives_clean/2026-Nov-ossec-archive-09.json`
- `archives_clean/2026-Oct-ossec-archive-22.json`
- `runs_frozen_20261114.jsonl`   (verified-clean runs = positive labels)
- `runs_all.jsonl`               (every run, clean + failed = mask)

## 3. Run
```
python run.py

```
or stage by stage: `python src/parse_archives.py`, `src/label_events.py`, `src/build_dataset.py`.

## Outputs (in `data/processed/`)

- `events.parquet` - flat event table

- `labelled_events.parquet` - with label / attack_type / run_id / split

- `windows.npz` - `X_train/val/test` (int sequences, shape N x 20), `y_*` (0/1), `atk_*` (attack type)

- `vocab.json` - log-key vocabulary (built from TRAIN only; index 0 `<pad>`, 1 `<unk>`)

- `dataset_report.json` - counts per split + the leakage check

## Design (cite in the methodology)

- **Attack days:** only Nov 9 (89 clean runs) and Oct 22 (5) are used. Other archive days

  hold unlabelled attacks (Oct 12/17 originals, Nov 6-7 CVE) and are excluded to keep the
  benign class clean.

- **Masking:** events inside any run window from `runs_all` that are NOT verified-clean
  positives are DROPPED, never labelled benign.

- **Leak-free split:** whole attack runs go to one split (stratified per type); benign split
  by time block per host; windows built after the split, never across a split or a >5 min gap.

- **Vocabulary** from the training split only; unseen keys -> `<unk>`.

- **Log key** = Event ID + logon type + ticket encryption + pre-auth + status class.

## Offline smoke test (optional)

`python make_synthetic.py` writes fake Wazuh-shaped data into `data/raw/`, so you can run the
whole pipeline without the real files to confirm your environment works. Delete `data/` after.
Results on synthetic data are meaningless.

## Next

`windows.npz` feeds the models: LSTM/BiLSTM (supervised on `y`), LogBERT (train on benign
windows only, threshold on validation). That trainer is the next deliverable.
