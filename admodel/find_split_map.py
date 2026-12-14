import json, pandas as pd

rep = json.load(open("../adpipe/data/processed/dataset_report.json"))

print("runs_per_split.kerberoast:", rep["runs_per_split"]["test"].get("kerberoast"),
      rep["runs_per_split"]["val"].get("kerberoast"), rep["runs_per_split"]["train"].get("kerberoast"))

# find the actual run-to-split assignment file
import glob

for f in glob.glob("../adpipe/**/*split*", recursive=True) + glob.glob("../adpipe/**/*runs*", recursive=True):

    print(f)
