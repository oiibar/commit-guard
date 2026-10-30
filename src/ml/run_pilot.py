"""Pilot experiment: dataset summary + B1, B2, B3 on a project-based split.

Usage:
    python -m src.ml.run_pilot --alerts data/processed/alerts.parquet --out src/ml/results
"""
import argparse
import json
import platform
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from src.ml.baselines.b3_features import make_features, make_model, pick_threshold  # noqa: E402
from src.ml.baselines.rules import b1_accept_all, b2_ignore_tests  # noqa: E402
from src.ml.data.split import check_no_leak, project_split  # noqa: E402
from src.ml.metrics import evaluate, relative_fpr_reduction  # noqa: E402
from src.ml.utils import set_seed  # noqa: E402

SEEDS = [54, 67, 20, 89, 44]


def summary(df):
    s = {"alerts": len(df), "tp": int(df.label.sum()), "fp": int((df.label == 0).sum()),
         "tp_share": round(float(df.label.mean()), 4), "projects": int(df.repo_url.nunique()),
         "commits": int(df.hash.nunique()), "files": int(df.file_change_id.nunique()),
         "by_split": {}}
    for sp, g in df.groupby("split"):
        s["by_split"][sp] = {"alerts": len(g), "tp": int(g.label.sum()),
                             "projects": int(g.repo_url.nunique())}
    s["top_rules"] = df.rule_id.value_counts().head(10).to_dict()
    s["tp_share_test_paths"] = round(float(df[df.is_test_path].label.mean()), 4) if df.is_test_path.any() else None
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", required=True)
    ap.add_argument("--files", help="files.parquet, to bring in is_test_path if missing")
    ap.add_argument("--out", default="src/ml/results")
    args = ap.parse_args()

    df = pd.read_csv(args.alerts) if args.alerts.endswith(".csv") else pd.read_parquet(args.alerts)
    if "is_test_path" not in df.columns:
        from src.ml.data.prepare_cvefixes import is_test_path
        df["is_test_path"] = df["filename"].map(is_test_path)
    df["split"] = project_split(df, seed=20)
    check_no_leak(df)
    test, val, train = (df[df.split == s] for s in ("test", "val", "train"))
    y = test.label.to_numpy()

    results = {"B1": evaluate(y, b1_accept_all(test)),
               "B2": evaluate(y, b2_ignore_tests(test))}

    X = make_features(df)
    runs, model_name = [], None
    pos_w = (train.label == 0).sum() / max(train.label.sum(), 1)
    for seed in SEEDS:
        set_seed(seed)
        model, model_name = make_model(seed, pos_w)
        model.fit(X.loc[train.index], train.label)
        thr = pick_threshold(val.label, model.predict_proba(X.loc[val.index])[:, 1])
        t0 = time.perf_counter()
        p = model.predict_proba(X.loc[test.index])[:, 1]
        infer_ms = (time.perf_counter() - t0) * 1000 / max(len(test), 1)
        m = evaluate(y, (p >= thr).astype(int), p)
        m.update(seed=seed, threshold=thr, infer_ms_per_alert=infer_ms)
        runs.append(m)
    keys = ["recall", "precision", "f1", "fpr", "mcc", "pr_auc"]
    results["B3"] = {k: {"mean": float(np.mean([r[k] for r in runs])),
                         "sd": float(np.std([r[k] for r in runs], ddof=1))} for k in keys}
    results["B3"]["model"] = model_name
    results["B3"]["runs"] = runs
    for name in ("B2",):
        results[name]["fpr_reduction_vs_b1"] = relative_fpr_reduction(results[name]["fpr"])
    results["B3"]["fpr_reduction_vs_b1"] = relative_fpr_reduction(results["B3"]["fpr"]["mean"])

    # error analysis: the real vulnerabilities B3 hid in the median-seed run
    best = runs[len(runs) // 2]
    model, _ = make_model(best["seed"], pos_w)
    model.fit(X.loc[train.index], train.label)
    p = model.predict_proba(X.loc[test.index])[:, 1]
    missed = test[(p < best["threshold"]) & (y == 1)]
    errors = missed[["alert_id", "repo_url", "cve_id", "filename", "rule_id", "start_line"]].head(15)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    env = {"python": platform.python_version(), "pandas": pd.__version__,
           "numpy": np.__version__, "sklearn": sklearn.__version__, "platform": platform.platform()}
    (out / "dataset_summary.json").write_text(json.dumps(summary(df), indent=2))
    (out / "metrics.json").write_text(json.dumps({"env": env, "results": results}, indent=2))
    errors.to_csv(out / "b3_missed_true_positives.csv", index=False)
    pd.DataFrame({"alert_id": test.alert_id, "label": y, "b3_score": p,
                  "b3_threshold": best["threshold"], "b2_pred": b2_ignore_tests(test)}) \
        .to_csv(out / "test_predictions.csv", index=False)
    pd.Series(dict(zip(X.columns, getattr(model, "feature_importances_", [np.nan] * X.shape[1])))) \
        .sort_values(ascending=False).to_csv(out / "b3_feature_importance.csv", header=["importance"])

    print(json.dumps(summary(df), indent=2))
    print(f"\n{'system':<6}{'recall':>8}{'prec':>8}{'F1':>8}{'FPR':>8}{'MCC':>8}{'PR-AUC':>9}")
    for name in ("B1", "B2"):
        r = results[name]
        print(f"{name:<6}{r['recall']:>8.3f}{r['precision']:>8.3f}{r['f1']:>8.3f}{r['fpr']:>8.3f}{r['mcc']:>8.3f}{'-':>9}")
    r = results["B3"]
    print(f"{'B3':<6}" + "".join(f"{r[k]['mean']:>8.3f}" for k in keys[:5]) + f"{r['pr_auc']['mean']:>9.3f}"
          + f"   (mean of {len(SEEDS)} seeds, {model_name})")


if __name__ == "__main__":
    main()
