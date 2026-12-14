"""
Splits by attack RUN (not by row), so overlapping windows from the same run
never land on both sides of a split. Benign data is split by time block.

Stratifies the attack-run split WITHIN each attack_type so every type is
represented in train/val/test, rather than pooling all attack run_ids together
(which can accidentally put an entire rare attack type into just one split).
"""
import sys
import numpy as np
import pandas as pd


def main(labelled_path: str, out_dir: str, test_frac=0.3, val_frac=0.15, seed=1234):
    df = pd.read_parquet(labelled_path)
    rng = np.random.default_rng(seed)

    attack_df = df[df["label"] == 1]
    benign_df = df[df["label"] == 0].sort_values("timestamp")

    # stratify: split run_ids separately WITHIN each attack_type so every
    # type is represented in train/val/test, not just pooled randomly
    train_runs, val_runs, test_runs = set(), set(), set()
    for attack_type, group in attack_df.groupby("attack_type"):
        runs = group["run_id"].dropna().unique().tolist()
        runs = list(rng.permutation(runs))
        n = len(runs)
        n_test = max(1, int(n * test_frac)) if n >= 3 else (1 if n > 1 else 0)
        n_val = max(1, int(n * val_frac)) if n >= 3 else 0
        test_runs.update(runs[:n_test])
        val_runs.update(runs[n_test:n_test + n_val])
        train_runs.update(runs[n_test + n_val:])
        print(f"{attack_type}: {n} runs -> train={n - n_test - n_val}, val={n_val}, test={n_test}")

    n = len(benign_df)
    b_train_end = int(n * (1 - test_frac - val_frac))
    b_val_end = int(n * (1 - test_frac))
    benign_train = benign_df.iloc[:b_train_end]
    benign_val = benign_df.iloc[b_train_end:b_val_end]
    benign_test = benign_df.iloc[b_val_end:]

    train = pd.concat([benign_train, attack_df[attack_df["run_id"].isin(train_runs)]])
    val = pd.concat([benign_val, attack_df[attack_df["run_id"].isin(val_runs)]])
    test = pd.concat([benign_test, attack_df[attack_df["run_id"].isin(test_runs)]])

    train_ids = set(train.loc[train["label"] == 1, "run_id"])
    val_ids = set(val.loc[val["label"] == 1, "run_id"])
    test_ids = set(test.loc[test["label"] == 1, "run_id"])
    assert not (train_ids & val_ids), "leakage: run_id shared between train and val"
    assert not (train_ids & test_ids), "leakage: run_id shared between train and test"
    assert not (val_ids & test_ids), "leakage: run_id shared between val and test"
    print("leakage check passed: no run_id appears in more than one split")

    for name, part in [("train", train), ("val", val), ("test", test)]:
        part = part.sort_values("timestamp")
        part.to_parquet(f"{out_dir}/{name}.parquet", index=False)
        print(name, len(part), "rows, label counts:", part["label"].value_counts().to_dict())
        if (part["label"] == 1).any():
            print("  attack types:", part.loc[part["label"] == 1, "attack_type"].value_counts().to_dict())


if __name__ == "__main__":
    labelled_path = sys.argv[1] if len(sys.argv) > 1 else "data/processed/labelled_events.parquet"
    out_dir = sys.argv[2] if len(sys.argv) > 2 else "data/processed"
    main(labelled_path, out_dir)