"""
Summarise a downloaded dataset tree without uploading any data:
  python -I server/inventory.py /content/pqc --out inventory.json
Per directory: file counts and total size by extension. For up to 3 CSV/parquet/JSON files per
directory: columns, dtypes and 3 example rows (long values cut to 120 characters).
"""
import argparse, json, os, sys
from collections import defaultdict
import pandas as pd


def peek(path):
    try:
        if path.endswith(".parquet"):
            df = pd.read_parquet(path).head(3)
        elif path.endswith((".csv", ".tsv", ".txt")):
            df = pd.read_csv(path, nrows=3, sep=None, engine="python")
        elif path.endswith(".json"):
            return {"json_head": open(path).read(600)}
        else:
            return None
        return {"columns": [str(c) for c in df.columns], "dtypes": {str(k): str(v) for k, v in df.dtypes.items()},
                "rows": [{str(k): str(v)[:120] for k, v in r.items()} for r in df.to_dict("records")]}
    except Exception as e:
        return {"error": str(e)[:200]}


def main():
    a = argparse.ArgumentParser()
    a.add_argument("root")
    a.add_argument("--out", default="inventory.json")
    args = a.parse_args()
    dirs = defaultdict(lambda: dict(files=defaultdict(int), bytes=defaultdict(int), samples={}))
    for d, _, files in os.walk(args.root):
        rel = os.path.relpath(d, args.root)
        for f in sorted(files):
            ext = os.path.splitext(f)[1].lower() or "(none)"
            p = os.path.join(d, f)
            dirs[rel]["files"][ext] += 1
            dirs[rel]["bytes"][ext] += os.path.getsize(p)
            if len(dirs[rel]["samples"]) < 3 and ext in (".csv", ".parquet", ".json", ".tsv", ".txt"):
                dirs[rel]["samples"][f] = peek(p)
    out = {k: dict(files=dict(v["files"]), mb={e: round(b / 2**20, 2) for e, b in v["bytes"].items()}, samples=v["samples"])
           for k, v in sorted(dirs.items())}
    json.dump(out, open(args.out, "w"), indent=1)
    for k, v in out.items():
        print(f"{k}: {v['files']}  MB={sum(v['mb'].values()):.1f}")
    print(f"{len(out)} directories -> {args.out}")


if __name__ == "__main__":
    main()
