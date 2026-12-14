"""Read-only audit of data/raw. Writes data/DATA_AUDIT.md. Standard library only.
Usage (PowerShell, from the project folder):  python audit_data.py
Optional:  python audit_data.py D:\\path\\to\\raw
"""
import csv, json, os, re, sys
from collections import Counter
from datetime import datetime

RAW = sys.argv[1] if len(sys.argv) > 1 else os.path.join("data", "raw")
OUT = os.path.join(os.path.dirname(RAW.rstrip("\\/")) or ".", "DATA_AUDIT.md")

SECRET_PATTERNS = [
    (re.compile(r"\$krb5[a-z0-9]+\$[^\s\"']+", re.I), "<KRB-HASH>"),
    (re.compile(r"\b[a-fA-F0-9]{32}\b"), "<HEX32>"),
    (re.compile(r"(?i)(pass(word)?|pwd|secret|token)\"?\s*[:=]\s*\"?[^\s\",}]+"), r"\1=<MASKED>"),
]
out = []


def mask(s):
    for rx, rep in SECRET_PATTERNS:
        s = rx.sub(rep, s)
    return s


def w(line=""):
    out.append(line)


def has_secret(text):
    return any(rx.search(text) for rx, _ in SECRET_PATTERNS)


def dig(d, *path):
    for p in path:
        if not isinstance(d, dict) or p not in d:
            return None
        d = d[p]
    return d


def iter_json_records(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        first = f.read(1)
        f.seek(0)
        if first == "[":
            for r in json.load(f):
                yield r
        else:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        yield {"_unparsed": line[:200]}


def audit_events(path):
    n, ids, agents, ts_min, ts_max, bad = 0, Counter(), Counter(), None, None, 0
    keys = Counter()
    sample = None
    for r in iter_json_records(path):
        n += 1
        if "_unparsed" in r:
            bad += 1
            continue
        keys.update(r.keys())
        if sample is None:
            sample = r
        eid = dig(r, "data", "win", "system", "eventID")
        agent = dig(r, "agent", "name")
        ids[(agent, eid)] += 1
        agents[agent] += 1
        t = r.get("timestamp")
        if t:
            ts_min = t if ts_min is None or t < ts_min else ts_min
            ts_max = t if ts_max is None or t > ts_max else ts_max
    w(f"- records: {n} (unparseable lines: {bad})")
    w(f"- top-level keys: {dict(keys.most_common(12))}")
    w(f"- time range: {ts_min} to {ts_max}")
    w(f"- events per agent: {dict(agents)}")
    w("- events per agent and Event ID (top 25):")
    for (a, e), c in ids.most_common(25):
        w(f"    - {a} / {e}: {c}")
    if sample:
        w("- sample record (masked, truncated):")
        w("```")
        w(mask(json.dumps(sample)[:900]))
        w("```")


def audit_runs(path):
    recs = [r for r in iter_json_records(path) if "_unparsed" not in r]
    w(f"- run records: {len(recs)}")
    if not recs:
        return
    keys = Counter(k for r in recs for k in r)
    w(f"- keys: {dict(keys)}")
    atk_key = next((k for k in keys if "attack" in k.lower()), None) or \
              next((k for k in keys if "type" in k.lower()), None)
    if atk_key:
        w(f"- runs per `{atk_key}`: {dict(Counter(str(r.get(atk_key)) for r in recs))}")
    for k in keys:
        if any(s in k.lower() for s in ("tool", "target", "account", "user")):
            w(f"- values of `{k}`: {dict(Counter(str(r.get(k)) for r in recs).most_common(12))}")
    starts = [str(r[k]) for r in recs for k in r if "start" in k.lower()]
    ends = [str(r[k]) for r in recs for k in r if "end" in k.lower()]
    if starts:
        w(f"- earliest start: {min(starts)}; latest end: {max(ends) if ends else 'n/a'}")
    w("- sample record (masked):")
    w("```")
    w(mask(json.dumps(recs[0])[:600]))
    w("```")


def audit_csv(path):
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as f:
        rd = csv.reader(f)
        header = next(rd, [])
        n, label_counts, label_idx = 0, Counter(), None
        for i, h in enumerate(header):
            if "label" in h.lower() or "attack" in h.lower():
                label_idx = i
        for row in rd:
            n += 1
            if label_idx is not None and label_idx < len(row):
                label_counts[row[label_idx]] += 1
    w(f"- rows: {n}; columns ({len(header)}): {header[:25]}")
    if label_idx is not None:
        w(f"- label column `{header[label_idx]}` values: {dict(label_counts.most_common(12))}")
        w("- CHECK: was this label made from the run log or from alerts?")


def audit_text(path):
    n = 0
    secret = False
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        head = []
        for line in f:
            n += 1
            if len(head) < 3:
                head.append(mask(line.rstrip()[:200]))
            if not secret and has_secret(line):
                secret = True
    w(f"- lines: {n}; contains secret-like strings: {secret}")
    w("- first lines (masked):")
    w("```")
    w("\n".join(head))
    w("```")


def main():
    if not os.path.isdir(RAW):
        sys.exit(f"Folder not found: {RAW}")
    w("# Data audit")
    w(f"Generated {datetime.now():%Y-%m-%d %H:%M}. Read-only; secrets masked in samples.")
    for root, _, files in os.walk(RAW):
        for name in sorted(files):
            p = os.path.join(root, name)
            rel = os.path.relpath(p, RAW)
            size = os.path.getsize(p)
            w(f"\n## {rel}  ({size/1024:.0f} KB)")
            ext = os.path.splitext(name)[1].lower()
            try:
                if ext in (".json", ".jsonl"):
                    low = name.lower()
                    if "run" in low or "ground" in low:
                        audit_runs(p)
                    else:
                        audit_events(p)
                elif ext == ".csv":
                    audit_csv(p)
                else:
                    audit_text(p)
            except Exception as e:  # keep going on odd files
                w(f"- could not audit: {type(e).__name__}: {e}")
    with open(OUT, "w", encoding="utf-8") as f:
        f.write("\n".join(out))
    print(f"Wrote {OUT}")


main()
