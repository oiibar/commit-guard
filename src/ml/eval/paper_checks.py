"""Robustness checks and paper tables for IEEE DG 2027 (run after eval/main_table.py).

1. Time split: train on older commits, test on the newest 15% (split_time). The val set for thresholds and
   early stopping is the newest 15% of the time-train commits, built with the same rule. B3 parameters are the
   ones tuned on the grouped split, not re-tuned.
2. Leave-file-out: grouped test metrics without the largest file, and without the 3 largest files.
3. Paper tables (results/paper_tables/*.csv) and the PR figure (conference/paper/figures/pr_test.pdf).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "features", ML_ROOT / "labeling", ML_ROOT / "baselines", ML_ROOT / "data"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import handmade
import utils
from eval.metrics import evaluate, pick_threshold, success_check
from models import xgb
from split import time_view

STAGE = "[eval/paper_checks]"
CFG = utils.load_config()
R = utils.ml_path(CFG["paths"]["results"])
FIG_DIR = ML_ROOT.parents[1] / "conference" / "paper" / "figures"
METRICS = ["tp", "fp", "tn", "fn", "recall", "precision", "f1", "fpr", "mcc", "pr_auc"]
SEEDED = ["B3-M", "B3-M-nosize"]
SINGLE = ["B5-rule", "B6-size"]
MAIN = ["B1", "B2", "B5-rule", "B6-size", "B3-M", "B3-M-nosize", "CB-V0", "CB-V1", "CB-V3", "CB-control",
        "CB-V2", "B3-A", "B4"]


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def single_scores(fit: pd.DataFrame, d: pd.DataFrame) -> dict[str, np.ndarray]:
    return {"B5-rule": handmade.rule_rate(fit.rule_id, fit.y, d.rule_id, handmade.B3["te_smoothing"]),
            "B6-size": -d.code_lines.to_numpy(dtype=float)}


def time_frame(interim: Path, processed: Path) -> pd.DataFrame:
    df = handmade.load(interim, processed, ("train", "val", "test")).drop(columns="split")
    meta = pd.read_parquet(processed / "split_v1.parquet", columns=["alert_id", "split_time"])
    meta = meta.merge(pd.read_parquet(interim / "alerts_labeled.parquet", columns=["alert_id", "hash", "file_change_id"]),
                      on="alert_id")
    meta = meta.merge(pd.read_parquet(interim / "files_clean.parquet", columns=["file_change_id", "author_date"]),
                      on="file_change_id").drop(columns="file_change_id")
    df = df.merge(meta, on="alert_id", validate="one_to_one")
    old = df[df.split_time == "train"].copy()
    inner = time_view(old, CFG["split"]["time_test_share"]).map({"train": "train", "test": "val", "dropped": "dropped"})
    df["split"] = "dropped"
    df.loc[old.index, "split"] = inner
    df.loc[df.split_time == "test", "split"] = "test"
    for a, b in (("train", "val"), ("train", "test"), ("val", "test")):
        assert not set(df.group_id[df.split == a]) & set(df.group_id[df.split == b]), f"group leak {a}/{b}"
        when = pd.to_datetime(df.author_date, utc=True)
        assert when[df.split == a].max() <= when[df.split == b].min(), f"{a} is not older than {b}"
    return df[df.split != "dropped"].sort_values("alert_id", ignore_index=True)


def time_split(df: pd.DataFrame, out_dir: Path) -> pd.DataFrame:
    rows = []
    m = {s: df.split == s for s in ("train", "val", "test")}
    b1 = {s: evaluate(df.y[m[s]], np.ones(m[s].sum(), int), np.ones(m[s].sum())) for s in ("val", "test")}
    rows += [{"system": "B1", "seed": None, "split": s, **b1[s]} for s in ("val", "test")]
    params = handmade.B3["params"]["M"]
    for name, drop in (("B3-M", ()), ("B3-M-nosize", tuple(handmade.B3["ablation_drop"]))):
        res = xgb.run_seeds(df, "M", params, CFG["seeds"], drop, name=f"time_{name}", scores=out_dir)
        rows += [{"system": name, "seed": r["seed"], "split": s, **{k: r[s][k] for k in METRICS},
                  "threshold": r[s]["threshold"]} for r in res["runs"] for s in ("val", "test")]
        log(f"time split {name}: test PR-AUC {res['summary']['test']['pr_auc']['mean']:.3f}")
    tr = df[m["train"]]
    for name in SINGLE:
        sc = {s: single_scores(tr, df[m[s]])[name] for s in ("val", "test")}
        t = pick_threshold(df.y[m["val"]], sc["val"], handmade.B3["min_recall"])
        rows += [{"system": name, "seed": 0, "split": s, **evaluate(df.y[m[s]], (sc[s] >= t).astype(int), sc[s]),
                  "threshold": t} for s in ("val", "test")]
    out = pd.DataFrame(rows)
    chk = out.apply(lambda r: success_check(r, b1[r.split]), axis=1, result_type="expand")
    out[["fpr_reduction", "recall_drop_pp", "passed"]] = chk[["fpr_reduction", "recall_drop_pp", "passed"]]
    for s in ("train", "val", "test"):
        log(f"time {s}: {m[s].sum()} alerts, {df.hash[m[s]].nunique()} commits, TP share {df.y[m[s]].mean():.4f}, "
            f"dates {df.author_date[m[s]].min()[:10]} to {df.author_date[m[s]].max()[:10]}")
    return out


def summarise(rows: pd.DataFrame) -> pd.DataFrame:
    g = rows.groupby(["system", "split"], sort=False)
    out = pd.concat([g[METRICS].mean().add_suffix("_mean"), g[METRICS].std().fillna(0.0).add_suffix("_sd")], axis=1)
    out["n_seeds"], out["seeds_passing"] = g.size(), g.passed.sum()
    return out.reset_index()


def leave_file_out(interim: Path) -> pd.DataFrame:
    seeds = pd.read_csv(R / "main_table_seeds.csv")
    thr = json.loads((R / "thresholds.json").read_text(encoding="utf-8"))["systems"]
    files = pd.read_parquet(interim / "alerts_labeled.parquet", columns=["alert_id", "file_change_id"])
    rows = []
    for name in [*SEEDED, *SINGLE]:
        for seed in seeds[(seeds.system == name) & (seeds.split == "test")].seed:
            seed = int(seed)
            d = pd.read_parquet(R / "scores" / f"{name}_seed{seed}_test.parquet").merge(files, on="alert_id")
            top = d.file_change_id.value_counts()
            t = thr[name][str(seed)]["threshold"]
            for k in (0, 1, 3):
                e = d[~d.file_change_id.isin(top.index[:k])]
                rows.append({"system": name, "seed": seed, "files_left_out": k, "alerts": len(e),
                             "left_out_share": 1 - len(e) / len(d), "tp_share": e.y.mean(),
                             **evaluate(e.y, (e.score >= t).astype(int), e.score)})
    out = pd.DataFrame(rows)
    b1 = {"fpr": 1.0, "recall": 1.0}  # B1 flags everything on any subset
    out["passed"] = [success_check(r, b1)["passed"] for r in out.to_dict("records")]
    return out


def ci(boot: pd.DataFrame, system: str, metric: str) -> str:
    r = boot[(boot.system == system) & (boot.metric == metric)]
    return "" if r.empty else f"{r.ci_low.iloc[0]:.3f}-{r.ci_high.iloc[0]:.3f}"


def paper_tables(interim: Path, processed: Path, time_sum: pd.DataFrame, lfo: pd.DataFrame, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    mt, boot = pd.read_csv(R / "main_table.csv"), pd.read_csv(R / "bootstrap.csv")
    t = mt[mt.split == "test"].set_index("system").loc[MAIN]
    main = pd.DataFrame({
        "system": t.index, "upper_bound": t.upper_bound.values, "n_seeds": t.n_seeds.values,
        "seeds_passing": t.seeds_passing.values,
        **{f"{m}_{k}": t[f"{m}_{k}"].values for m in ("recall", "precision", "fpr", "mcc", "pr_auc") for k in ("mean", "sd")},
        **{f"{m}_ci95": [ci(boot, s, m) for s in t.index] for m in ("recall", "fpr", "pr_auc")}})
    main.to_csv(out / "table_main_test.csv", index=False)

    s = pd.read_csv(R / "main_table_seeds.csv")
    s = s[s.system.isin(SEEDED) & (s.split == "test")][["system", "seed", "threshold", "recall", "fpr", "precision",
                                                         "pr_auc", "vs_b1_passed"]]
    s.to_csv(out / "table_seeds_b3.csv", index=False)

    ts = time_sum[time_sum.split == "test"].set_index("system")
    conf = []
    for name in ["B6-size", "B5-rule", "B3-M", "B3-M-nosize"]:
        r = t.loc[name]
        conf.append({"system": name, "grouped_pr_auc": r.pr_auc_mean, "grouped_pr_auc_ci95": ci(boot, name, "pr_auc"),
                     "grouped_fpr": r.fpr_mean, "grouped_recall": r.recall_mean,
                     "time_pr_auc": ts.loc[name, "pr_auc_mean"], "time_fpr": ts.loc[name, "fpr_mean"],
                     "time_recall": ts.loc[name, "recall_mean"]})
    pd.DataFrame(conf).to_csv(out / "table_confound.csv", index=False)

    lfo.groupby(["system", "files_left_out"]).agg(
        alerts=("alerts", "first"), left_out_share=("left_out_share", "first"), tp_share=("tp_share", "first"),
        recall=("recall", "mean"), fpr=("fpr", "mean"), pr_auc=("pr_auc", "mean"), seeds_passing=("passed", "sum"),
        n_seeds=("seed", "size")).reset_index().to_csv(out / "table_leave_file_out.csv", index=False)

    a = pd.read_parquet(interim / "alerts_labeled.parquet", columns=["alert_id", "language", "label", "repo_url", "hash"])
    used = set(pd.read_parquet(processed / "inputs_V0.parquet", columns=["alert_id"]).alert_id)
    g = a.groupby("language")
    lang = pd.DataFrame({"alerts": g.size(), "TP": g.label.apply(lambda x: (x == "TP").sum()),
                         "FP": g.label.apply(lambda x: (x == "FP").sum()),
                         "ambiguous": g.label.apply(lambda x: (x == "AMBIGUOUS").sum()),
                         "used_in_models": a.alert_id.isin(used).groupby(a.language).sum(),
                         "repos": g.repo_url.nunique(), "commits": g.hash.nunique()})
    lang.loc["All"] = [len(a), (a.label == "TP").sum(), (a.label == "FP").sum(), (a.label == "AMBIGUOUS").sum(),
                       a.alert_id.isin(used).sum(), a.repo_url.nunique(), a.hash.nunique()]
    lang["tp_share"] = lang.TP / (lang.TP + lang.FP)
    lang.reset_index().rename(columns={"index": "language"}).to_csv(out / "table_dataset_by_language.csv", index=False)
    log(f"wrote paper tables to {out}")


def pr_figure(path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from sklearn.metrics import precision_recall_curve
    look = {"B3-M": ("-", "0.0", 1.6), "B3-M-nosize": ("--", "0.0", 1.2), "B6-size": ("-.", "0.35", 1.2),
            "B5-rule": (":", "0.35", 1.4), "CB-V3": ("-", "0.6", 1.2), "CB-control": ("--", "0.6", 1.0)}
    stem = {"CB-V3": "V3_final", "CB-control": "control_final"}
    seeds = pd.read_csv(R / "main_table_seeds.csv")
    plt.rcParams.update({"font.size": 7, "font.family": "serif", "pdf.fonttype": 42})
    fig, ax = plt.subplots(figsize=(3.5, 2.5))
    base = None
    for name, (ls, col, lw) in look.items():
        seed = int(seeds[(seeds.system == name) & (seeds.split == "test")].seed.iloc[0])
        d = pd.read_parquet(R / "scores" / f"{stem.get(name, name)}_seed{seed}_test.parquet")
        p, r, _ = precision_recall_curve(d.y, d.score)
        ax.plot(r, p, ls=ls, color=col, lw=lw, label=name)
        base = d.y.mean()
    ax.axhline(base, color="0.5", lw=0.8, ls=(0, (1, 3)), label=f"base rate ({base:.3f})")
    ax.set(xlabel="Recall", ylabel="Precision", xlim=(0, 1), ylim=(0, 1))
    ax.legend(frameon=False, fontsize=6, loc="upper right")
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path)
    log(f"wrote {path} (first seed of each system)")


def main(argv=None) -> None:
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    interim, processed = utils.data_dir("interim", CFG), utils.data_dir("processed", CFG)
    tdir = R / "scores" / "time"
    tdir.mkdir(parents=True, exist_ok=True)
    rows = time_split(time_frame(interim, processed), tdir)
    rows.to_csv(R / "time_split_seeds.csv", index=False)
    tsum = summarise(rows)
    tsum.to_csv(R / "time_split.csv", index=False)
    lfo = leave_file_out(interim)
    lfo.to_csv(R / "leave_file_out.csv", index=False)
    paper_tables(interim, processed, tsum, lfo, R / "paper_tables")
    pr_figure(FIG_DIR / "pr_test.pdf")
    log("done: time_split.csv, time_split_seeds.csv, leave_file_out.csv, paper_tables/, pr_test.pdf")


if __name__ == "__main__":
    main()
