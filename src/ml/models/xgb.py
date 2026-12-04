from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost
from sklearn.metrics import average_precision_score

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "features", ML_ROOT / "labeling", ML_ROOT / "baselines"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from eval import b3_report as report
import handmade
import rules
import utils
from eval.metrics import evaluate, pick_threshold, success_check

STAGE = "[models/xgb]"
PHASE = "04_baselines"
SETTINGS = ["M", "A"]
METRICS = ["recall", "precision", "f1", "fpr", "mcc", "pr_auc", "threshold"]
B3 = handmade.B3


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def sample_trials(n: int, seed: int, space: dict) -> list[dict]:
    rng = np.random.default_rng(seed)
    ints = {"max_depth", "min_child_weight"}
    return [{k: int(rng.integers(lo, hi + 1)) if k in ints else float(rng.uniform(lo, hi))
             for k, (lo, hi) in space.items()} for _ in range(n)]


def at_edge(params: dict, space: dict) -> list[str]:
    return [k for k, v in params.items() if k in space
            and not 0.05 < (v - space[k][0]) / (space[k][1] - space[k][0]) < 0.95]


def fit(xtr, ytr, xva, yva, params: dict, seed: int) -> xgboost.XGBClassifier:
    clf = xgboost.XGBClassifier(n_estimators=B3["n_estimators"], early_stopping_rounds=B3["early_stopping"],
                                eval_metric="aucpr", tree_method="hist", enable_categorical=True,
                                scale_pos_weight=float((ytr == 0).sum() / (ytr == 1).sum()), random_state=seed,
                                **params)
    return clf.fit(xtr, ytr, eval_set=[(xva, yva)], verbose=False)


def score(clf, x) -> np.ndarray:
    return clf.predict_proba(x)[:, 1]


def tune(df: pd.DataFrame, setting: str) -> tuple[pd.DataFrame, dict]:
    if (df.split == "test").any():
        raise ValueError("tune() must never see test rows")
    tr, va = (df.split == "train"), (df.split == "val")
    x = handmade.features(df, tr, setting)
    xtr, ytr, xva, yva = x[tr], df.y[tr], x[va], df.y[va]
    rows = []
    for i, params in enumerate(sample_trials(B3["n_trials"], B3["tune_seed"], B3["space"])):
        clf = fit(xtr, ytr, xva, yva, params, B3["tune_seed"])
        rows.append({"setting": setting, "trial": i, **params, "best_iteration": int(clf.best_iteration),
                     "train_pr_auc": float(average_precision_score(ytr, score(clf, xtr))),
                     "val_pr_auc": float(average_precision_score(yva, score(clf, xva)))})
        log(f"{setting} trial {i}: val PR-AUC {rows[-1]['val_pr_auc']:.4f}")
    trials = pd.DataFrame(rows)
    best = trials.loc[trials.val_pr_auc.idxmax()]
    params = {k: (int(best[k]) if k in ("max_depth", "min_child_weight") else float(best[k])) for k in B3["space"]}
    d = df.copy()
    d.loc[tr, "y"] = ytr.sample(frac=1, random_state=B3["tune_seed"]).to_numpy()
    xs = handmade.features(d, tr, setting)
    clf = fit(xs[tr], d.y[tr], xs[va], yva, params, B3["tune_seed"])
    return trials, {"params": params, "edge": at_edge(params, B3["space"]), "val_pr_auc": float(best.val_pr_auc),
                    "train_pr_auc": float(best.train_pr_auc), "best_iteration": int(best.best_iteration),
                    "shuffled_val_pr_auc": float(average_precision_score(yva, score(clf, xva))),
                    "val_tp_share": float(yva.mean())}


def run_seeds(df: pd.DataFrame, setting: str, params: dict, seeds: list[int], drop: tuple = (), *,
              name: str, scores: Path) -> dict:
    tr = df.split == "train"
    x = handmade.features(df, tr, setting).drop(columns=list(drop))
    m = {s: df.split == s for s in ("train", "val", "test")}
    runs, gains, curves = [], [], None
    for seed in seeds:
        utils.set_seed(seed)
        clf = fit(x[tr], df.y[tr], x[m["val"]], df.y[m["val"]], params, seed)
        s = {k: score(clf, x[v]) for k, v in m.items()}
        thr = pick_threshold(df.y[m["val"]], s["val"], B3["min_recall"])
        for k in ("val", "test"):
            pd.DataFrame({"alert_id": df.alert_id[m[k]].to_numpy(), "y": df.y[m[k]].to_numpy(),
                          "score": s[k]}).to_parquet(scores / f"{name}_seed{seed}_{k}.parquet")
        runs.append({"seed": seed, "train_pr_auc": float(average_precision_score(df.y[tr], s["train"])),
                     "best_iteration": int(clf.best_iteration),
                     **{k: {**evaluate(df.y[m[k]], (s[k] >= thr).astype(int), s[k]), "threshold": thr}
                        for k in ("val", "test")}})
        gains.append(clf.get_booster().get_score(importance_type="total_gain"))
        curves = curves or {"y": df.y[m["test"]].tolist(), "s": s["test"].tolist()}
    gain = pd.DataFrame(gains).fillna(0).mean().sort_values(ascending=False)
    return {"runs": runs, "summary": summarise(runs), "gain_share": (gain / gain.sum()).to_dict(),
            "features": list(x.columns), "test_curve_first_seed": curves}


def summarise(runs: list[dict]) -> dict:
    return {k: {f: {"mean": statistics.mean(r[k][f] for r in runs), "sd": statistics.stdev(r[k][f] for r in runs)}
                for f in [*METRICS, "tp", "fp", "tn", "fn"]} for k in ("val", "test")}


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stage", choices=["tune", "final"], required=True)
    ap.add_argument("--setting", choices=SETTINGS, default=None)
    args = ap.parse_args(argv)
    cfg = utils.load_config()
    interim, processed = utils.data_dir("interim", cfg), utils.data_dir("processed", cfg)
    results = utils.ml_path(cfg["paths"]["results"])
    results.mkdir(parents=True, exist_ok=True)
    settings = [args.setting] if args.setting else SETTINGS

    manifest = json.loads((utils.docs_dir("02_labeling") / "labels_v1_manifest.json").read_text(encoding="utf-8"))
    if rules.sha256(interim / "alerts_labeled.parquet") != manifest["sha256"]["data/interim/alerts_labeled.parquet"]:
        raise SystemExit("alerts_labeled.parquet does not match labels_v1_manifest.json")

    if args.stage == "tune":
        df = handmade.load(interim, processed, ("train", "val"))
        out = {s: tune(df, s) for s in settings}
        csv, js = results / B3["tuning_file"], results / "b3_tuning.json"
        old = pd.read_csv(csv) if csv.exists() else pd.DataFrame(columns=["setting"])
        pd.concat([old[~old.setting.isin(settings)], *(t for t, _ in out.values())]).to_csv(csv, index=False)
        summary = {**(json.loads(js.read_text(encoding="utf-8")) if js.exists() else {}),
                   **{s: v for s, (_, v) in out.items()}}
        (results / "b3_tuning.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
        log(json.dumps(summary, indent=2))
        return

    for s in settings:
        if not B3["params"].get(s):
            raise SystemExit(f"b3.params.{s} is empty in main.yaml: run --stage tune and freeze the parameters first")
    df = handmade.load(interim, processed, ("train", "val", "test"))
    base = json.loads((results / cfg["baselines"]["results_file"]).read_text(encoding="utf-8"))
    for s in ("val", "test"):
        assert rules.ids_hash(df.alert_id[df.split == s]) == base["sha256"][f"{s}_alert_ids"], f"{s} rows differ from B1/B2"
    b4 = {s: evaluate(df.y[df.split == s], rules.b4(df[df.split == s]), rules.b4(df[df.split == s]))
          for s in ("val", "test")}
    edges = np.quantile(df.code_lines[df.split == "train"], [0, 0.2, 0.4, 0.6, 0.8, 1])
    edges[0], edges[-1] = -np.inf, np.inf
    size_bin = pd.cut(df.code_lines, edges, labels=["q1 smallest", "q2", "q3", "q4", "q5 largest"])
    file_size = {"tp_share_by_train_quintile": df.y.groupby([size_bin, df.split], observed=True).mean().unstack().to_dict(),
                 **{s: {"pr_auc_smaller_file_first": float(average_precision_score(df.y[df.split == s],
                                                                                   -df.code_lines[df.split == s])),
                        "largest_file_share": float(df.file_change_id[df.split == s].value_counts(normalize=True).iloc[0])}
                    for s in ("val", "test")}}
    scores = results / "scores"
    scores.mkdir(exist_ok=True)
    systems = {f"B3-{s}": run_seeds(df, s, B3["params"][s], cfg["seeds"], name=f"B3-{s}", scores=scores)
               for s in settings}
    if "M" in settings:
        systems["B3-M-nosize"] = run_seeds(df, "M", B3["params"]["M"], cfg["seeds"], tuple(B3["ablation_drop"]),
                                           name="B3-M-nosize", scores=scores)
    for name, v in systems.items():
        v["success_check"] = success_check({k: v["summary"]["test"][k]["mean"] for k in ("fpr", "recall")},
                                           base["systems"]["B1"]["test"])
        v["seeds_passing"] = sum(success_check(r["test"], base["systems"]["B1"]["test"])["passed"] for r in v["runs"])
        log(f"{name} test: " + ", ".join(f"{k} {v['summary']['test'][k]['mean']:.3f}" for k in METRICS))
    out = {"seeds": cfg["seeds"], "semgrep": base["semgrep"], "sha256": base["sha256"], "params": B3["params"],
           "params_note": B3.get("params_note", ""), "min_recall": B3["min_recall"], "space": B3["space"], "ablation_drop": B3["ablation_drop"],
           "rows": {s: {"alerts": int((df.split == s).sum()), "tp": int(df.y[df.split == s].sum())}
                    for s in ("train", "val", "test")},
           "systems": systems, "B4": b4, "file_size": file_size,
           "tuning": json.loads((results / "b3_tuning.json").read_text(encoding="utf-8"))}
    (results / B3["results_file"]).write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8", newline="\n")
    report.figures(out, base, cfg)
    report.write(out, base, utils.docs_dir(PHASE) / "b3_report.md")
    log(f"wrote {results / B3['results_file']} and the B3 report")


if __name__ == "__main__":
    main()
