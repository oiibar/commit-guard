"""One-feature baselines for the paper: B5-rule (train rule precision) and B6-size (smaller file first).

Writes score files in the same format as B3 so eval/main_table.py thresholds them on val and bootstraps them.
Both are deterministic, so they use one run named seed 0.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "features", ML_ROOT / "labeling", ML_ROOT / "baselines"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import handmade
import utils

STAGE = "[baselines/single_feature]"
SEED = 0
SPLITS = ("val", "test")


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def scores(df: pd.DataFrame) -> dict[str, dict[str, np.ndarray]]:
    tr = df[df.split == "train"]
    out = {"B5-rule": {}, "B6-size": {}}
    for s in SPLITS:
        d = df[df.split == s]
        out["B5-rule"][s] = handmade.rule_rate(tr.rule_id, tr.y, d.rule_id, handmade.B3["te_smoothing"])
        out["B6-size"][s] = -d.code_lines.to_numpy(dtype=float)
    return out


def main(argv=None) -> None:
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    cfg = utils.load_config()
    df = handmade.load(utils.data_dir("interim", cfg), utils.data_dir("processed", cfg), ("train", *SPLITS))
    df = df.sort_values("alert_id", ignore_index=True)
    out_dir = utils.ml_path(cfg["paths"]["results"]) / "scores"
    for name, by_split in scores(df).items():
        for s, sc in by_split.items():
            d = df[df.split == s]
            pd.DataFrame({"alert_id": d.alert_id.to_numpy(), "y": d.y.to_numpy(), "score": sc}).to_parquet(
                out_dir / f"{name}_seed{SEED}_{s}.parquet")
        log(f"wrote {name} val/test scores")


if __name__ == "__main__":
    main()
