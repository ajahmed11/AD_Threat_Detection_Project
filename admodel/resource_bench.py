#!/usr/bin/env python3
"""Measure CPU and memory footprint of each trained model during sustained
inference, using the real test-set windows and the same window_scores() loop
evaluate.py uses for latency. Samples process CPU% and RSS memory with psutil.

Requires bundles created first:
    python make_bundle.py lstm serve_bundle_lstm
    python make_bundle.py bilstm serve_bundle_bilstm
    python make_bundle.py logbert serve_bundle_logbert

Then:
    python resource_bench.py
"""
from __future__ import annotations
import json, sys, time, threading
from pathlib import Path
import numpy as np
import torch
import psutil

from admodel import config, data as D, models, evaluate

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
BUNDLES = {
    "lstm": HERE / "serve_bundle_lstm",
    "bilstm": HERE / "serve_bundle_bilstm",
    "logbert": HERE / "serve_bundle_logbert",
}
DURATION_S = 10.0
SAMPLE_INTERVAL_S = 0.1


def _load_model(name, bundle_dir, vocab_size):

    model = models.build(name, vocab_size)
    state = torch.load(bundle_dir / "model.pt", map_location="cpu", weights_only=True)
    model.load_state_dict(state)
    model.eval()
    return model


def _monitor(proc, stop_evt, samples):

    proc.cpu_percent(interval=None)  # prime the internal counter
    while not stop_evt.is_set():
        time.sleep(SAMPLE_INTERVAL_S)
        samples["cpu"].append(proc.cpu_percent(interval=None))
        samples["mem_mb"].append(proc.memory_info().rss / (1024 * 1024))


def bench_model(name, model, X_test, mask_id):

    proc = psutil.Process()
    samples = {"cpu": [], "mem_mb": []}
    stop_evt = threading.Event()
    th = threading.Thread(target=_monitor, args=(proc, stop_evt, samples), daemon=True)

    baseline_mem = proc.memory_info().rss / (1024 * 1024)
    th.start()
    t_end = time.perf_counter() + DURATION_S
    n_windows = 0
   
    while time.perf_counter() < t_end:
   
        evaluate.window_scores(model, name, X_test, mask_id, batch_windows=64)
        n_windows += len(X_test)
    stop_evt.set()
    th.join()

    cpu = samples["cpu"][1:]
    mem = samples["mem_mb"]
    ncpu = psutil.cpu_count(logical=True)
   
    return {
        "cpu_percent_mean": round(float(np.mean(cpu)), 2) if cpu else None,
        "cpu_percent_peak": round(float(np.max(cpu)), 2) if cpu else None,
        "cpu_percent_mean_of_system": round(float(np.mean(cpu)) / ncpu, 2) if cpu else None,
        "memory_mb_baseline": round(baseline_mem, 1),
        "memory_mb_mean": round(float(np.mean(mem)), 1) if mem else None,
        "memory_mb_peak": round(float(np.max(mem)), 1) if mem else None,
        "memory_mb_delta_peak": round(float(np.max(mem)) - baseline_mem, 1) if mem else None,
        "windows_scored": n_windows,
        "duration_s": DURATION_S,
        "cpu_count_logical": ncpu,
    }


def main():
  
    ds = D.load_dataset()
    vs, mask_id, X_test = ds["vocab_size"], ds["mask_id"], ds["X_test"]

    out = {}
    
    for name, bdir in [(n, b) for n, b in BUNDLES.items() if len(sys.argv) < 2 or n in sys.argv[1:]]:
        if not (bdir / "model.pt").exists():
            print(f"skip {name}: {bdir} not found (run make_bundle.py {name} {bdir} first)")
            continue
        print(f"benchmarking {name} ...")
        model = _load_model(name, bdir, vs)
        out[name] = bench_model(name, model, X_test, mask_id)
        print(f"  {name}: {out[name]}")

    f = RESULTS / "resource_usage.json"; old = json.loads(f.read_text()) if f.exists() else {}; old.update(out); f.write_text(json.dumps(old, indent=2))
    print(f"\nwrote {RESULTS/'resource_usage.json'}")


if __name__ == "__main__":
    main()
