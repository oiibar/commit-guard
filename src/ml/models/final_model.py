from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

import utils
from models.train_codebert import prob

STAGE = "[models/final_model]"
TOL = 1e-4


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--limit", type=int, help="first N test rows, for a dry run that writes nothing")
    a = ap.parse_args(argv)
    cfg = utils.load_config()
    M = cfg["model"]
    if not M.get("final_dir"):
        raise SystemExit("model.final_dir is empty in main.yaml")
    model_dir, results = utils.ml_path(M["final_dir"]), utils.ml_path(cfg["paths"]["results"])
    scores = results / "scores"
    meta = json.loads((scores / f"{model_dir.name}_meta.json").read_text(encoding="utf-8"))
    thr = json.loads((results / "thresholds.json").read_text(encoding="utf-8"))["systems"][f"CB-{meta['variant']}"][
        str(meta["seed"])]
    saved = pd.read_parquet(scores / f"{model_dir.name}_test.parquet").set_index("alert_id").score
    val = pd.read_parquet(scores / f"{model_dir.name}_val.parquet").score
    df = pd.read_parquet(utils.data_dir("processed", cfg) / f"inputs_{meta['variant']}.parquet")
    df = df[df.split == "test"]
    if a.limit:
        df = df.head(a.limit)

    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    tok = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir).eval()
    out = []
    with torch.inference_mode():
        for i in range(0, len(df), M["eval_batch_size"]):
            c = df.iloc[i:i + M["eval_batch_size"]]
            enc = tok(c.text_a.tolist(), c.text_b.tolist(), truncation="longest_first", max_length=meta["max_len"],
                      padding=True, return_tensors="pt")
            out.append(prob(model(**enc).logits))
            log(f"{i + len(c)}/{len(df)} test rows")
    new = np.concatenate(out)
    old = saved.loc[df.alert_id].to_numpy()
    diff = float(np.abs(new - old).max())
    flips = int(((new >= thr["threshold"]) != (old >= thr["threshold"])).sum())
    log(f"max abs score difference {diff:.2e} over {len(df)} test rows, {flips} decisions change at the threshold")
    if diff > TOL:
        raise SystemExit(f"reload does not reproduce the saved test scores within {TOL}")
    if a.limit:
        return
    guard = {"name": model_dir.name, "base_model": M["name"], "variant": meta["variant"], "seed": meta["seed"],
             "threshold": thr["threshold"], "val_recall_at_threshold": thr["val_recall"],
             "val_pr_auc": max(meta["val_pr_auc_by_epoch"]), "val_score_range": [float(val.min()), float(val.max())],
             "max_len": meta["max_len"], "build_len": cfg["inputs"]["build_len"],
             "budgets": cfg["inputs"]["budgets"], "lr": meta["lr"],
             "cw_power": meta["cw_power"], "semgrep_version": cfg["semgrep"]["version"],
             "rules_commit": cfg["semgrep"]["rules_commit"],
             "reload_check": {"rows": len(df), "max_abs_diff": diff, "tolerance": TOL, "decisions_changed": flips}}
    (model_dir / "commit_guard.json").write_text(json.dumps(guard, indent=2) + "\n", encoding="utf-8", newline="\n")
    log(f"wrote {model_dir / 'commit_guard.json'}")


if __name__ == "__main__":
    main()
