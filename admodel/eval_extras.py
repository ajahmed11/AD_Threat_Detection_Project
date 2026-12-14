#!/usr/bin/env python3
"""Confusion matrices and bootstrap 95% confidence intervals for the three anomaly detectors
on the held-out test windows, using the saved serving bundles (seed 0).

Run from the admodel folder:   python eval_extras.py
Output: results/eval_extras.json and results/confusion_matrices.png
"""
from __future__ import annotations
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import torch
from sklearn.metrics import average_precision_score, roc_auc_score

from admodel import config, data as D, models, evaluate

HERE = Path(__file__).resolve().parent
BUNDLES = {"lstm": "serve_bundle_lstm", "bilstm": "serve_bundle_bilstm",
           "logbert": "serve_bundle_logbert"}

N_BOOT = 2000


def load(name):

    b = HERE / BUNDLES[name]
    meta = json.loads((b / "meta.json").read_text())
    m = models.build(name, int(meta["vocab_size"]))
    m.load_state_dict(torch.load(b / "model.pt", map_location="cpu", weights_only=True))
    m.eval()

    return m, float(meta["threshold"])


def counts(y, pred):

    tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum()); tn = int(((pred == 0) & (y == 0)).sum())

    return tp, fp, fn, tn


def rates(tp, fp, fn, tn):

    p = tp / (tp + fp) if tp + fp else np.nan
    r = tp / (tp + fn) if tp + fn else np.nan
    f1 = 2 * p * r / (p + r) if p == p and r == r and (p + r) else np.nan
    fpr = fp / (fp + tn) if fp + tn else np.nan

    return {"precision": p, "recall": r, "f1": f1, "fpr": fpr}


def wilson(k, n, z=1.96):

    if n == 0:

        return [None, None]

    ph = k / n
    d = 1 + z * z / n
    c = (ph + z * z / (2 * n)) / d
    h = z * np.sqrt(ph * (1 - ph) / n + z * z / (4 * n * n)) / d

    return [round(float(max(0, c - h)), 3), round(float(min(1, c + h)), 3)]


def main() -> int:

    ds = D.load_dataset()
    y = ds["y_test"].astype(int)
    atk = np.asarray(ds["atk_test"])
    rng = np.random.default_rng(0)
    out, mats = {}, {}

    print(f"test windows={len(y)}  attack windows={int(y.sum())}")

    for name in BUNDLES:
        model, thr = load(name)
        s = evaluate.window_scores(model, name, ds["X_test"], ds["mask_id"])
        pred = (s >= thr).astype(int)
        tp, fp, fn, tn = counts(y, pred)
        pt = rates(tp, fp, fn, tn)
        boots = {k: [] for k in ("precision", "recall", "f1", "fpr", "roc_auc", "pr_auc")}

        for _ in range(N_BOOT):
            i = rng.integers(0, len(y), len(y))
            yb, pb, sb = y[i], pred[i], s[i]
            r = rates(*counts(yb, pb))

            for k in r:
                boots[k].append(r[k])

            if 0 < yb.sum() < len(yb):
                boots["roc_auc"].append(roc_auc_score(yb, sb))
                boots["pr_auc"].append(average_precision_score(yb, sb))
        ci = {k: [round(float(np.nanpercentile(v, 2.5)), 3), round(float(np.nanpercentile(v, 97.5)), 3)]
              for k, v in boots.items() if v}
        per = {}

        for a in sorted(set(atk) - {"benign"}):

            m = atk == a
            k, n = int(pred[m].sum()), int(m.sum())
            per[a] = {"detected": k, "windows": n, "recall": round(k / n, 3) if n else None,
                      "wilson95": wilson(k, n)}
        out[name] = {"threshold": thr, "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
                     "point": {k: (None if v != v else round(float(v), 3)) for k, v in pt.items()},
                     "roc_auc": round(float(roc_auc_score(y, s)), 3),
                     "pr_auc": round(float(average_precision_score(y, s)), 3),
                     "ci95_bootstrap": ci, "per_attack": per}
        mats[name] = np.array([[tn, fp], [fn, tp]])

        print(f"\n{name}: TP={tp} FP={fp} FN={fn} TN={tn}  "
              f"P={out[name]['point']['precision']} R={out[name]['point']['recall']} "
              f"FPR={out[name]['point']['fpr']}")

        for k in ("precision", "recall", "f1", "fpr"):

            print(f"   {k:9} 95% CI {ci[k]}")
        print("   per-attack:", {a: f"{v['detected']}/{v['windows']}" for a, v in per.items()})

    (config.RESULTS_DIR / "eval_extras.json").write_text(json.dumps(out, indent=2))
    fig, ax = plt.subplots(1, 3, figsize=(10, 3.4))

    for a_, (name, m) in zip(ax, mats.items()):
        a_.imshow(m, cmap="Blues")

        for (i, j), v in np.ndenumerate(m):
            a_.text(j, i, str(v), ha="center", va="center",
                    color="white" if v > m.max() / 2 else "black", fontsize=13)
        a_.set_xticks([0, 1], ["pred benign", "pred attack"], fontsize=8)
        a_.set_yticks([0, 1], ["true benign", "true attack"], fontsize=8)
        a_.set_title(name)

    plt.tight_layout()
    plt.savefig(config.RESULTS_DIR / "confusion_matrices.png", dpi=140)

    print(f"\nwrote {config.RESULTS_DIR / 'eval_extras.json'} and confusion_matrices.png")

    return 0


if __name__ == "__main__":

    raise SystemExit(main())
