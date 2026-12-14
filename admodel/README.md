# admodel - LSTM / BiLSTM / LogBERT anomaly detectors

Trains all three models on **benign** log-key windows only and detects AD identity attacks
as anomalies (masked log-key prediction error). Consumes `windows.npz` + `vocab.json` from
the `adpipe` pipeline. Answers RQ2 (LSTM vs BiLSTM) and RQ3 (vs LogBERT), with RQ4 latency.

## Why anomaly detection, not supervised
The dataset is ~94% benign with only a few dozen attack windows - far too few to train a
supervised deep classifier. Training on "normal" and flagging deviations is the correct
regime, and it makes all three models a clean, like-for-like comparison. (Cite this.)

## IMPORTANT: Python / PyTorch
PyTorch has **no wheels for Python 3.14** yet, so your current 3.14 will fail on
`pip install torch`. Use a dedicated Python 3.11 or 3.12:

```
# install Python 3.12, then:
py -3.12 -m venv .venv
.\.venv\Scripts\activate
pip install numpy pandas scikit-learn matplotlib
# GPU build for your RTX 3070 (CUDA 12.1):
pip install torch --index-url https://download.pytorch.org/whl/cu121
python -c "import torch; print(torch.cuda.is_available())"   # must print True
```

## Layout
Put `admodel/` next to `adpipe/` so it finds `adpipe/data/processed/windows.npz`
automatically. Otherwise edit `DATA_DIR` in `admodel/config.py`.

## Run
```
python run_all.py
```
Trains each model over 3 seeds (`config.SEEDS`), early-stopping on benign validation loss,
then evaluates once on the test set.

## Outputs (results/)
- `results.json` - precision / recall / F1 / FPR / ROC-AUC / PR-AUC (mean +/- std over seeds),
  per-attack recall, inference latency (single + batched, ms), parameter counts.
- `loss_curves.png`, `roc_curve.png`, `pr_curve.png`.

## How it works
- **Objective:** mask ~15% of positions in a benign window; predict them from context
  (cross-entropy). LSTM = left context only; BiLSTM = both directions (this is the ONLY
  difference, so RQ2 is isolated); LogBERT = transformer encoder + a hypersphere
  (volume-minimising) term on a [DIST] token.
- **Anomaly score:** mask each position once; count positions whose true key is not in the
  model's top-g (`config.TOPG`) predictions. LogBERT adds the normalised hypersphere distance.
- **Threshold:** chosen on validation to maximise F1; the test set is scored once.

## Tuning knobs (config.py)
`EMBED_DIM`, `HIDDEN`, `NUM_LAYERS`, `MASK_PROB`, `TOPG`, `EPOCHS`, `LR`. If recall is low,
try a larger `TOPG` (looser) or more epochs; if FPR is high, a smaller `TOPG` (stricter).
Dataset density (more attack windows) is controlled back in `adpipe` via the window stride
and the label pad.
