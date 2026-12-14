#!/usr/bin/env python3
"""Build the five-way comparison figure + table from the result files.

Reads the anomaly results (results/results.json), the supervised results
(results/results_supervised.json) and the window-level rule scores
(../adpipe/data/processed/rules_window_scores.json), and writes:
  results/comparison_bar.png   - grouped bars (precision/recall/F1/FPR)
  results/comparison.json      - the tidy comparison table

Run from the admodel project root:
    python compare_models.py
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
RULES = HERE.parent / "adpipe" / "data" / "processed" / "rules_window_scores.json"


def _m(d, k):

    """Pull a mean out of a {'mean':..,'std':..} metric block."""

    v = d.get(k)

    return round(float(v["mean"]), 3) if isinstance(v, dict) else (round(float(v), 3) if v is not None else None)


def main() -> int:

    anom = json.loads((RESULTS / "results.json").read_text())
    sup = json.loads((RESULTS / "results_supervised.json").read_text())
    rules = json.loads(RULES.read_text()) if RULES.exists() else None

    rows = []

    if rules:

        rows.append(("Rules\n(custom)", rules["precision"], rules["recall"],
                     rules["f1"], rules["fpr"], None))

    rows.append(("LSTM\nanomaly",   _m(anom["lstm"], "precision"),  _m(anom["lstm"], "recall"),
                 _m(anom["lstm"], "f1"),  _m(anom["lstm"], "fpr"),  _m(anom["lstm"], "roc_auc")))

    rows.append(("BiLSTM\nanomaly", _m(anom["bilstm"], "precision"),_m(anom["bilstm"], "recall"),
                 _m(anom["bilstm"], "f1"),_m(anom["bilstm"], "fpr"),_m(anom["bilstm"], "roc_auc")))

    rows.append(("LogBERT\nanomaly",_m(anom["logbert"], "precision"),_m(anom["logbert"], "recall"),
                 _m(anom["logbert"], "f1"),_m(anom["logbert"], "fpr"),_m(anom["logbert"], "roc_auc")))

    rows.append(("LSTM\nsupervised",  _m(sup["lstm"], "precision"),  _m(sup["lstm"], "recall"),
                 _m(sup["lstm"], "f1"),  _m(sup["lstm"], "fpr"),  _m(sup["lstm"], "roc_auc")))

    rows.append(("BiLSTM\nsupervised",_m(sup["bilstm"], "precision"),_m(sup["bilstm"], "recall"),
                 _m(sup["bilstm"], "f1"),_m(sup["bilstm"], "fpr"),_m(sup["bilstm"], "roc_auc")))

    # tidy json
    comp = {r[0].replace("\n", " "): {"precision": r[1], "recall": r[2],
            "f1": r[3], "fpr": r[4], "roc_auc": r[5]} for r in rows}

    (RESULTS / "comparison.json").write_text(json.dumps(comp, indent=2))

    labels = [r[0] for r in rows]

    P = [r[1] for r in rows]; R = [r[2] for r in rows]

    F1 = [r[3] for r in rows]; FPR = [r[4] for r in rows]

    x = np.arange(len(labels)); w = 0.2
    fig, ax = plt.subplots(figsize=(9.5, 4.6))
    ax.bar(x - 1.5 * w, P,  w, label="Precision", color="#2563eb")
    ax.bar(x - 0.5 * w, R,  w, label="Recall",    color="#16a34a")
    ax.bar(x + 0.5 * w, F1, w, label="F1",        color="#9333ea")
    ax.bar(x + 1.5 * w, FPR, w, label="FPR (lower=better)", color="#dc2626")
    ax.set_xticks(x); ax.set_xticklabels(labels, fontsize=8.5)
    ax.set_ylabel("score"); ax.set_ylim(0, 0.85)
    ax.set_title("AD identity-attack detection: rules vs LSTM/BiLSTM/LogBERT (test set, 3-seed mean)")
    ax.legend(ncol=4, fontsize=8, loc="upper center", bbox_to_anchor=(0.5, -0.12))
    ax.grid(axis="y", ls=":", lw=.5, alpha=.5)

    fig.tight_layout(); fig.savefig(RESULTS / "comparison_bar.png", dpi=140, bbox_inches="tight")
    plt.close(fig)

    print(f"wrote {RESULTS/'comparison_bar.png'}")

    print(f"wrote {RESULTS/'comparison.json'}")

    for name, m in comp.items():

        print(f"  {name:20s} P={m['precision']} R={m['recall']} F1={m['f1']} "
              f"FPR={m['fpr']} ROC-AUC={m['roc_auc']}")

    _per_attack_chart(anom, sup, rules)

    return 0


def _per_attack_chart(anom, sup, rules):

    """Grouped bars of per-attack-type recall across every approach."""

    # test split contains AS-REP, Spray, DCSync (Kerberoast is not in test)

    order = [("AS-REP", "asrep"), ("Spray", "spray"), ("DCSync", "dcsync")]

    def pick(block, key):

        pa = block.get("per_attack_recall") or block.get("per_attack_recall_last") or {}

        return [pa.get(k) if pa.get(k) is not None else 0.0 for _, k in order]

    series = []

    if rules:

        pa = rules.get("per_attack_recall", {})
        series.append(("Rules (custom)", [pa.get(k, 0.0) for _, k in order]))

    series += [
        ("LSTM anomaly",      pick(anom["lstm"], None)),
        ("BiLSTM anomaly",    pick(anom["bilstm"], None)),
        ("LogBERT anomaly",   pick(anom["logbert"], None)),
        ("LSTM supervised",   pick(sup["lstm"], None)),
        ("BiLSTM supervised", pick(sup["bilstm"], None)),
    ]

    attacks = [a for a, _ in order]
    colors = ["#64748b", "#93c5fd", "#60a5fa", "#a78bfa", "#34d399", "#059669"]
    x = np.arange(len(attacks)); w = 0.13

    fig, ax = plt.subplots(figsize=(8.6, 4.5))
    n = len(series)

    for i, (name, vals) in enumerate(series):

        ax.bar(x + (i - (n - 1) / 2) * w, vals, w, label=name, color=colors[i % len(colors)])
    ax.set_xticks(x); ax.set_xticklabels(attacks)
    ax.set_ylabel("recall (detection rate)"); ax.set_ylim(0, 1.08)
    ax.set_title("Per-attack-type recall (test set)")
    ax.legend(ncol=3, fontsize=7.5, loc="upper center", bbox_to_anchor=(0.5, -0.11))
    ax.grid(axis="y", ls=":", lw=.5, alpha=.5)

    fig.tight_layout(); fig.savefig(RESULTS / "per_attack_recall.png", dpi=140, bbox_inches="tight")

    plt.close(fig)

    print(f"wrote {RESULTS/'per_attack_recall.png'}")


if __name__ == "__main__":

    raise SystemExit(main())
