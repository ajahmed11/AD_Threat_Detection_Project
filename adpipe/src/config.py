"""
Central configuration for the AD identity-attack ML dataset pipeline.
"""
import os
from pathlib import Path

RAW_DIR = Path(r"D:\Final_Year\CSP\Lab_Project\data\raw")


OUT_DIR = (Path(os.environ["ADPIPE_OUT_DIR"]) if os.environ.get("ADPIPE_OUT_DIR")
           else Path(__file__).resolve().parent.parent / "data" / "processed")

OUT_DIR.mkdir(parents=True, exist_ok=True)

ARCHIVE_FILES = [
    RAW_DIR / "archives_clean" / "2026-Nov-ossec-archive-09.json",
    RAW_DIR / "archives_clean" / "2026-Oct-ossec-archive-22.json",
]

FROZEN_RUNS = RAW_DIR / "runs_frozen_20261114.jsonl"
ALL_RUNS    = RAW_DIR / "runs_all.jsonl"

EVENTS_PARQUET   = OUT_DIR / "events.parquet"
LABELLED_PARQUET = OUT_DIR / "labelled_events.parquet"
DATASET_NPZ      = OUT_DIR / "windows.npz"
VOCAB_JSON       = OUT_DIR / "vocab.json"
REPORT_JSON      = OUT_DIR / "dataset_report.json"

PAD_SECONDS = 5

WINDOW_LEN = int(os.environ.get("ADPIPE_WINDOW_LEN", 20))
WINDOW_STRIDE = int(os.environ.get("ADPIPE_WINDOW_STRIDE", 10))
MAX_GAP_SECONDS = 300

VAL_FRAC = 0.15
TEST_FRAC = 0.15
SEED = 1234

KEY_FIELDS = ["event_id", "logon_type", "ticket_enc", "preauth", "status_class"]
UNK = "<unk>"
PAD = "<pad>"
