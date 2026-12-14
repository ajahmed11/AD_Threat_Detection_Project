"""Run the whole dataset pipeline in order: parse -> label -> build.
Usage:  python run.py

"""
import runpy, sys
sys.path.insert(0, "src")
for stage in ("parse_archives", "label_events", "build_dataset"):
    print(f"\n===== {stage} =====")
    runpy.run_path(f"src/{stage}.py", run_name="__main__")
print("\nDone. Outputs in data/processed/ (windows.npz, vocab.json, dataset_report.json).")
