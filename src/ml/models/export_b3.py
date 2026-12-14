"""Export the final model (B3-M, XGBoost, first seed) for serving: predict.py loads what this writes.

Writes src/ml/artifacts/b3_m.json (the booster) and b3_m_meta.json (threshold, train rule rates, category lists).
The refit must reproduce the saved B3-M test scores, so the served model is the one in the results tables.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "features", ML_ROOT / "labeling", ML_ROOT / "baselines"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import handmade
import utils
from models import xgb

STAGE = "[models/export_b3]"
OUT = ML_ROOT / "artifacts"
TOL = 1e-6


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def main() -> None:
    cfg = utils.load_config()
    interim, processed = utils.data_dir("interim", cfg), utils.data_dir("processed", cfg)
    results = utils.ml_path(cfg["paths"]["results"])
    seed = cfg["seeds"][0]

    df = handmade.load(interim, processed, ("train", "val", "test"))
    tr, va, te = (df.split == s for s in ("train", "val", "test"))
    x = handmade.features(df, tr, "M")
    utils.set_seed(seed)
    clf = xgb.fit(x[tr], df.y[tr], x[va], df.y[va], handmade.B3["params"]["M"], seed)
    saved = pd.read_parquet(results / "scores" / f"B3-M_seed{seed}_test.parquet").set_index("alert_id").score
    diff = float(abs(xgb.score(clf, x[te]) - saved.loc[df.alert_id[te]].to_numpy()).max())
    log(f"refit seed {seed} vs saved test scores: max abs diff {diff:.2e}")
    if diff > TOL:
        raise SystemExit("refit does not reproduce the saved B3-M scores")

    train = df[tr]
    rules = sorted(train.rule_id.unique())
    rates = handmade.rule_rate(train.rule_id, train.y, pd.Series(rules), handmade.B3["te_smoothing"])
    thr = json.loads((results / "thresholds.json").read_text(encoding="utf-8"))["systems"]["B3-M"][str(seed)]
    meta = {"model_version": f"b3-m-xgb-seed{seed}", "threshold": thr["threshold"],
            "val_recall_at_threshold": thr["val_recall"], "prior": float(train.y.mean()),
            "rule_rates": dict(zip(rules, map(float, rates))),
            "cats": {c: [str(v) for v in x[c].cat.categories] for c in handmade.CATS},
            "features": list(x.columns), "refit_max_abs_diff": diff}
    OUT.mkdir(exist_ok=True)
    clf.save_model(OUT / "b3_m.json")
    (OUT / "b3_m_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n")
    log(f"wrote {OUT / 'b3_m.json'} and b3_m_meta.json")


if __name__ == "__main__":
    main()
