"""B3-M latency on CPU, per test commit, in the same scope as eval/latency.py for CodeBERT.

Timed per commit: context extraction for every alert (tree-sitter), the 31 features, and predict_proba.
Not timed (same as CodeBERT): fetching the commit from GitHub and running Semgrep.
The model is refit with the first seed and must reproduce the saved B3-M test scores before anything is timed.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "features", ML_ROOT / "labeling", ML_ROOT / "baselines"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import handmade
import utils
from context import extract
from models import xgb

STAGE = "[eval/latency_b3]"
CFG = utils.load_config()
L = CFG["evaluation"]["latency"]
TOL = 1e-6
FILE_COLS = ["file_change_id", "diff", "msg", "files_in_commit", "diff_added", "diff_deleted", "code_lines", "code_before"]


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def requests(interim: Path, test_ids: set) -> list[pd.DataFrame]:
    """Every Semgrep alert of each test commit (labelled or not), as the backend would send them."""
    alerts = pd.read_parquet(interim / "alerts_labeled.parquet",
                             columns=["alert_id", "file_change_id", "hash", "rule_id", "language", "severity", "cwe_rule",
                                      "path", "start_line", "end_line"])
    alerts = alerts[alerts.hash.isin(set(alerts.hash[alerts.alert_id.isin(test_ids)]))]
    files = pd.read_parquet(interim / "files_clean.parquet", columns=FILE_COLS,
                            filters=[("file_change_id", "in", sorted(set(alerts.file_change_id)))])
    df = alerts.merge(files, on="file_change_id", validate="many_to_one")
    return [g.reset_index(drop=True) for _, g in df.groupby("hash", sort=True)]


def build(req: pd.DataFrame, rule_table, cats: dict) -> pd.DataFrame:
    ctx = [extract(r.code_before or "", r.language, r.start_line, r.end_line, r.path) for r in req.itertuples()]
    d = req.assign(found=[c.found for c in ctx], start=[c.start for c in ctx], end=[c.end for c in ctx],
                   alert_snippet=[c.alert_snippet for c in ctx],
                   alerts_in_file=req.groupby("file_change_id").alert_id.transform("size"),
                   same_rule_in_file=req.groupby(["file_change_id", "rule_id"]).alert_id.transform("size"))
    return handmade.features(d, pd.Series(False, index=d.index), "M", rr=rule_table(d.rule_id), cats=cats)


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--passes", type=int, default=L["passes"])
    ap.add_argument("--limit", type=int, help="first N commits, for a dry run that writes nothing")
    a = ap.parse_args(argv)
    interim, processed = utils.data_dir("interim", CFG), utils.data_dir("processed", CFG)
    results = utils.ml_path(CFG["paths"]["results"])
    seed = CFG["seeds"][0]

    df = handmade.load(interim, processed, ("train", "val", "test"))
    tr, va = df.split == "train", df.split == "val"
    x = handmade.features(df, tr, "M")
    utils.set_seed(seed)
    clf = xgb.fit(x[tr], df.y[tr], x[va], df.y[va], handmade.B3["params"]["M"], seed)
    saved = pd.read_parquet(results / "scores" / f"B3-M_seed{seed}_test.parquet").set_index("alert_id").score
    te = df.split == "test"
    refit = pd.Series(xgb.score(clf, x[te]), index=df.alert_id[te].to_numpy())
    diff = float((refit - saved.loc[refit.index]).abs().max())
    log(f"refit seed {seed} vs saved test scores: max abs diff {diff:.2e}")
    if diff > TOL:
        raise SystemExit("refit does not reproduce the saved B3-M scores")

    model_path = results / "models" / f"B3-M_seed{seed}.json"
    model_path.parent.mkdir(parents=True, exist_ok=True)
    clf.save_model(model_path)
    t0 = time.perf_counter()
    import xgboost
    served = xgboost.XGBClassifier()
    served.load_model(model_path)
    load_s = time.perf_counter() - t0

    train = df[tr]
    k = handmade.B3["te_smoothing"]

    def rule_table(rules: pd.Series) -> np.ndarray:
        return handmade.rule_rate(train.rule_id, train.y, rules, k)

    cats = {c: list(x[c].cat.categories) for c in handmade.CATS}
    reqs = requests(interim, set(df.alert_id[te]))
    if a.limit:
        reqs = reqs[:a.limit]

    got = {}
    for r in reqs:
        s = xgb.score(served, build(r, rule_table, cats))
        got.update(zip(r.alert_id, s))
    ids = [i for i in refit.index if i in got]
    parity = float(np.abs(np.array([got[i] for i in ids]) - saved.loc[ids].to_numpy()).max())
    log(f"serving path vs saved scores on {len(ids)} test alerts: max abs diff {parity:.2e}")
    if parity > TOL:
        raise SystemExit("serving path features differ from training features")

    for r in reqs[:L["warmup"]]:
        xgb.score(served, build(r, rule_table, cats))
    rows = []
    for p in range(1, a.passes + 1):
        for r in reqs:
            t = time.perf_counter()
            feats = build(r, rule_table, cats)
            tb = time.perf_counter() - t
            xgb.score(served, feats)
            tm = time.perf_counter() - t - tb
            rows.append({"hash": r.hash.iloc[0], "pass": p, "n_alerts": len(r), "t_build_ms": tb * 1e3,
                         "t_model_ms": tm * 1e3, "t_total_ms": (tb + tm) * 1e3})
        log(f"pass {p} done")
    t = pd.DataFrame(rows)
    per_pass = t.groupby("pass").t_total_ms.agg(median="median", p95=lambda s: s.quantile(.95),
                                               p99=lambda s: s.quantile(.99))
    per_alert = t.t_total_ms / t.n_alerts
    summary = {
        "scope": "per commit: context extraction + 31 features + predict_proba; excludes GitHub fetch and Semgrep",
        "model": model_path.relative_to(utils.ml_path()).as_posix(), "seed": seed, "threads": "xgboost default",
        "n_commits": int(t.hash.nunique()), "n_alerts": int(t[t["pass"] == 1].n_alerts.sum()), "passes": a.passes,
        "median_ms": float(per_pass["median"].mean()), "p95_ms": float(per_pass["p95"].mean()),
        "p99_ms": float(per_pass["p99"].mean()), "median_ms_per_alert": float(per_alert.median()),
        "share_build": float(t.t_build_ms.sum() / t.t_total_ms.sum()), "model_load_s": load_s,
        "parity_max_abs_diff": parity, "refit_max_abs_diff": diff,
    }
    log(json.dumps(summary, indent=2))
    if a.limit:
        return
    t.to_csv(results / "latency_b3.csv", index=False)
    path = results / "latency_summary.json"
    lat = json.loads(path.read_text(encoding="utf-8"))
    lat["b3_m"] = summary
    path.write_text(json.dumps(lat, indent=2) + "\n", encoding="utf-8", newline="\n")
    log(f"wrote latency_b3.csv and the b3_m block of {path.name}")


if __name__ == "__main__":
    main()
