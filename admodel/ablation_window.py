#!/usr/bin/env python3
"""rebuild the dataset at several window lengths and re-evaluate.
Each length writes into admodel/ablation/w<N>/. Output: results/ablation_window.json and .csv
"""
from __future__ import annotations
import argparse
import csv
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ADPIPE = ROOT.parent / "adpipe"


def run(cmd, cwd, env):
   
    print(f"\n$ {' '.join(cmd)}   (cwd={cwd.name})", flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def main() -> int:
  
    ap = argparse.ArgumentParser()
    ap.add_argument("--windows", default="10,20,30")
    ap.add_argument("--models", default="lstm,logbert")
    ap.add_argument("--seeds", default="0,1,2")
    a = ap.parse_args()
    windows = [int(x) for x in a.windows.split(",")]
    models = [m for m in a.models.split(",") if m]
    out_rows, out_json = [], {}

    for w in windows:
   
        base = ROOT / "ablation" / f"w{w}"
        processed, results = base / "processed", base / "results"
        processed.mkdir(parents=True, exist_ok=True)
        results.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ,
                   ADPIPE_WINDOW_LEN=str(w), ADPIPE_WINDOW_STRIDE=str(max(1, w // 2)),
                   ADPIPE_OUT_DIR=str(processed),
                   ADMODEL_DATA_DIR=str(processed), ADMODEL_RESULTS_DIR=str(results),
                   ADMODEL_SEEDS=a.seeds)
   
        print(f"\n================ window length {w} (stride {max(1, w // 2)}) ================")
        run([sys.executable, "run.py"], ADPIPE, env)
        run([sys.executable, "run_all.py", *models], ROOT, env)
        res = json.loads((results / "results.json").read_text())
        rep = json.loads((processed / "dataset_report.json").read_text())
        out_json[str(w)] = {"results": res,
                            "test_windows": rep["splits"]["test"]["windows"],
                            "test_attack_windows": rep["splits"]["test"]["attack_windows"]}
        for m in models:
   
            r = res[m]
            out_rows.append({"window": w, "model": m,
                             "test_windows": rep["splits"]["test"]["windows"],
                             "attack_windows": rep["splits"]["test"]["attack_windows"],
                             **{k: r[k]["mean"] for k in ("f1", "precision", "recall", "fpr",
                                                          "roc_auc", "pr_auc") if r.get(k)},
                             "f1_std": r["f1"]["std"]})

    rd = ROOT / "results"
    rd.mkdir(exist_ok=True)
    (rd / "ablation_window.json").write_text(json.dumps(out_json, indent=2))
   
    with open(rd / "ablation_window.csv", "w", newline="") as f:
        w_ = csv.DictWriter(f, fieldnames=sorted({k for r in out_rows for k in r}))
        w_.writeheader(); w_.writerows(out_rows)
   
    print("\nwindow  model     F1     P      R      FPR    PR-AUC  (attack windows in test)")
   
    for r in out_rows:
   
        print(f"{r['window']:>6}  {r['model']:8} {r.get('f1', 0):.3f}  {r.get('precision', 0):.3f}  "
              f"{r.get('recall', 0):.3f}  {r.get('fpr', 0):.3f}  {r.get('pr_auc', 0):.3f}   "
              f"({r['attack_windows']})")
   
    print(f"\nwrote {rd / 'ablation_window.csv'}")
   
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
