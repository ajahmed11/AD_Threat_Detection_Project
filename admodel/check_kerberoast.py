import pandas as pd

df = pd.read_parquet("../adpipe/data/processed/labelled_events.parquet")

k = df[df["attack_type"] == "kerberoast"]

print("total kerberoast-labelled events:", len(k))

print(k.groupby("run_id")["timestamp"].agg(["count","min","max"]))

if "split" in df.columns:

    print(k.groupby("split").size())
