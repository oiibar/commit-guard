from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "features", ML_ROOT / "labeling", ML_ROOT / "baselines"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import rules
import utils
from eval.metrics import evaluate, pick_threshold, success_check

STAGE = "[eval/main_table]"
SPLITS = ["val", "test"]
METRICS = ["tp", "fp", "tn", "fn", "recall", "precision", "f1", "fpr", "mcc", "pr_auc"]
BOOT = ["recall", "fpr", "pr_auc", "precision"]
RULES = {"B1": rules.b1, "B2": rules.b2, "B4": rules.b4}
B3_SYSTEMS = ["B3-M", "B3-M-nosize", "B3-A"]
SINGLE = ["B5-rule", "B6-size"]  # baselines/single_feature.py, deterministic, one run named seed 0
UPPER = {"CB-V2", "B3-A", "B4"}
ABLATION = ["CB-V0", "CB-V1", "CB-V2", "CB-V3", "CB-control", "B3-M", "B3-A"]
SLICED = ["B3-M", "CB-V3"]
VERDICT = ["CB-V3", "B3-M"]
SIZE_BINS = ["q1 smallest", "q2", "q3", "q4", "q5 largest"]
TOKEN_EDGES = [0, 128, 256, 384, 512, np.inf]
TOKEN_BINS = ["<=128", "129-256", "257-384", "385-512", ">512"]
MIN_REPO_ALERTS = 30
TOL = 1e-9
GATE = {"thresholds": None}


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def read_scores(path: Path) -> pd.DataFrame:
    if path.stem.endswith("_test") and not (GATE["thresholds"] and Path(GATE["thresholds"]).exists()):
        raise RuntimeError(f"{path.name}: test scores stay locked until thresholds.json is written in this run")
    return pd.read_parquet(path, columns=["alert_id", "y", "score"]).sort_values("alert_id", ignore_index=True)


def scored_systems(cfg: dict) -> dict[str, tuple[str, list[int]]]:
    ev = cfg["evaluation"]
    return {**{f"CB-{v}": (f"{v}_final", ev["cb_seeds"]) for v in ev["cb_variants"]},
            **{s: (s, cfg["seeds"]) for s in B3_SYSTEMS}, **{s: (s, [0]) for s in SINGLE}}


def load_frame(interim: Path, processed: Path) -> pd.DataFrame:
    import handmade
    from inputs import pair_lengths

    df = handmade.load(interim, processed, ("train", *SPLITS))
    df = df.merge(pd.read_parquet(interim / "alerts_labeled.parquet", columns=["alert_id", "repo_url"]),
                  on="alert_id", validate="one_to_one")
    v3 = pd.read_parquet(processed / "inputs_V3.parquet", columns=["alert_id", "split", "text_a", "text_b"])
    v3 = v3[v3.split == "test"]
    return df.merge(pd.DataFrame({"alert_id": v3.alert_id.values, "tok_len": pair_lengths(v3)}), on="alert_id",
                    how="left", validate="one_to_one")


def recall_at(y: np.ndarray, pred: np.ndarray) -> float:
    return float((pred & (y == 1)).sum() / y.sum())


def boot_metrics(y: np.ndarray, p: np.ndarray, s: np.ndarray) -> np.ndarray:
    tp, kept, pos = (p * y).sum(1), p.sum(1), y.sum()
    ap = [average_precision_score(y, si) if 0 < pos < len(y) else np.nan for si in s]
    with np.errstate(divide="ignore", invalid="ignore"):
        return np.column_stack([tp / pos, (kept - tp) / (len(y) - pos), ap, tp / kept])


def draws(repos: np.ndarray, n: int, seed: int) -> list[np.ndarray]:
    groups = [np.flatnonzero(repos == r) for r in np.unique(repos)]
    rng = np.random.default_rng(seed)
    return [np.concatenate([groups[i] for i in rng.integers(0, len(groups), len(groups))]) for _ in range(n)]


def bootstrap(name: str, y: np.ndarray, p: np.ndarray, s: np.ndarray, idx: list[np.ndarray], n_repos: int) -> list:
    point = boot_metrics(y, p, s).mean(0)
    res = np.array([boot_metrics(y[i], p[:, i], s[:, i]).mean(0) for i in idx])
    lo, med, hi = np.nanpercentile(res, [2.5, 50, 97.5], axis=0)
    return [{"system": name, "metric": m, "point": point[j], "ci_low": lo[j], "median": med[j], "ci_high": hi[j],
             "n_boot": len(idx), "n_repos": n_repos, "n_seeds": len(p)} for j, m in enumerate(BOOT)]


def slices(name: str, te: pd.DataFrame, y: np.ndarray, p: np.ndarray, s: np.ndarray) -> list:
    rows = []
    for col in ("language", "size_quintile", "token_bin", "repo_url"):
        if col not in te:
            continue
        for val, ix in te.groupby(col, observed=True).indices.items():
            if col == "repo_url" and len(ix) < MIN_REPO_ALERTS:
                continue
            m = boot_metrics(y[ix], p[:, ix], s[:, ix]).mean(0)
            rows.append({"system": name, "slice": col, "value": val, "n": len(ix), "n_pos": int(y[ix].sum()),
                         "tp": float((p[:, ix] * y[ix]).sum(1).mean()), "recall": m[0], "fpr": m[1], "pr_auc": m[2],
                         "n_seeds": len(p)})
    return rows


def summarise(seeds: pd.DataFrame) -> pd.DataFrame:
    g = seeds.groupby(["system", "split"], sort=False)
    out = pd.concat([g[METRICS].mean().add_suffix("_mean"), g[METRICS].std().fillna(0.0).add_suffix("_sd")], axis=1)
    out = out[[f"{m}_{k}" for m in METRICS for k in ("mean", "sd")]]
    out["n_seeds"], out["seeds_passing"] = g.size(), g.vs_b1_passed.sum()
    out = out.reset_index()
    out["upper_bound"] = out.system.isin(UPPER)
    return out


def verdict(name: str, seeds: pd.DataFrame, b1: dict, op: dict, b3m_pr: float, file_pr: float,
            lat: dict | None = None) -> dict:
    lat_ok = bool(lat["nfr"]["median_ok"] and lat["nfr"]["p95_ok"]) if lat else None
    t = seeds[(seeds.system == name) & (seeds.split == "test")]
    mean = success_check({k: t[k].mean() for k in ("fpr", "recall")}, b1)
    worst = success_check({"fpr": t.fpr.max(), "recall": t.recall.min()}, b1)
    fprs = [v["fpr"] for v in op.values()]
    pr = float(t.pr_auc.mean())
    return {"n_seeds": len(t), "seeds": [int(x) for x in t.seed],
            "test": {k: {"mean": float(t[k].mean()), "sd": float(t[k].std()) if len(t) > 1 else 0.0}
                     for k in ("recall", "fpr", "precision", "pr_auc")},
            "success_check_mean": mean,
            "success_check_worst_seed": {**worst, "note": "highest FPR and lowest recall over seeds"},
            "seeds_passing": int(t.vs_b1_passed.sum()),
            "fpr_at_recall_0.95_test_operating_point": {
                "per_seed": op, "mean": float(np.mean(fprs)), "sd": float(np.std(fprs, ddof=1)) if len(fprs) > 1 else 0.0,
                "note": "threshold moved on test scores; describes the test set, never used as a threshold"},
            "pr_auc_minus_b3m": pr - b3m_pr, "pr_auc_minus_file_length": pr - file_pr, "file_length_pr_auc": file_pr,
            "latency": {"median_s": lat["all"]["median_mean"] if lat else None,
                        "p95_s": lat["all"]["p95_mean"] if lat else None, "passed": lat_ok,
                        "note": "from latency_summary.json, limits in its nfr block" if lat else "not measured"},
            "passed": {"fpr_recall_on_mean": mean["passed"], "fpr_recall_worst_seed": worst["passed"],
                       "all_seeds_pass": int(t.vs_b1_passed.sum()) == len(t),
                       "pr_auc_above_b3m": None if name == "B3-M" else bool(pr > b3m_pr),
                       "pr_auc_above_file_length": bool(pr > file_pr), "latency": lat_ok}}


def write_json(path: Path, obj) -> None:
    path.write_text(json.dumps(obj, indent=2, default=float) + "\n", encoding="utf-8", newline="\n")


def main(argv=None, frame: pd.DataFrame | None = None, results: Path | None = None, cfg: dict | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.parse_args(argv)
    GATE["thresholds"] = None
    cfg = cfg or utils.load_config()
    ev, min_recall = cfg["evaluation"], cfg["b3"]["min_recall"]
    results = results or utils.ml_path(cfg["paths"]["results"])
    scores_dir = results / "scores"
    base = json.loads((results / cfg["baselines"]["results_file"]).read_text(encoding="utf-8"))
    b3 = json.loads((results / cfg["b3"]["results_file"]).read_text(encoding="utf-8"))
    if frame is None:
        frame = load_frame(utils.data_dir("interim", cfg), utils.data_dir("processed", cfg))
    edges = np.quantile(frame.code_lines[frame.split == "train"], [0, 0.2, 0.4, 0.6, 0.8, 1])
    edges[0], edges[-1] = -np.inf, np.inf
    frame = frame.assign(size_quintile=pd.cut(frame.code_lines, edges, labels=SIZE_BINS))
    if "tok_len" in frame:
        frame["token_bin"] = pd.cut(frame.tok_len, TOKEN_EDGES, labels=TOKEN_BINS)
    split = {s: frame[frame.split == s].sort_values("alert_id", ignore_index=True) for s in SPLITS}
    for s in SPLITS:
        assert rules.ids_hash(split[s].alert_id) == base["sha256"][f"{s}_alert_ids"], f"{s} frame ids differ"
    systems = scored_systems(cfg)

    val, thr = {}, {}
    for name, (stem, seeds) in systems.items():
        thr[name] = {}
        for seed in seeds:
            v = val[name, seed] = read_scores(scores_dir / f"{stem}_seed{seed}_val.parquet")
            t = pick_threshold(v.y, v.score, min_recall)
            thr[name][str(seed)] = {"threshold": t, "val_recall": recall_at(v.y.values, (v.score >= t).values)}
    thr_path = results / "thresholds.json"
    write_json(thr_path, {"min_recall": min_recall, "rule": "pick_threshold on each run's own val scores",
                          "rules_without_threshold": list(RULES), "systems": thr})
    GATE["thresholds"] = thr_path
    log(f"phase A: {sum(map(len, thr.values()))} thresholds from val written to {thr_path}")

    runs = {name: {None: {s: (lambda pr: (pr, pr))(fn(split[s])) for s in SPLITS}} for name, fn in RULES.items()}
    for name, (stem, seeds) in systems.items():
        runs[name] = {}
        for seed in seeds:
            t = thr[name][str(seed)]["threshold"]
            d = {"val": val[name, seed], "test": read_scores(scores_dir / f"{stem}_seed{seed}_test.parquet")}
            for s in SPLITS:
                assert rules.ids_hash(d[s].alert_id) == base["sha256"][f"{s}_alert_ids"], f"{name} {seed} {s} ids"
                assert np.array_equal(d[s].alert_id, split[s].alert_id) and np.array_equal(d[s].y, split[s].y)
            runs[name][seed] = {s: ((d[s].score.values >= t).astype(int), d[s].score.values) for s in SPLITS}
    log(f"phase B: test read for {len(systems)} scored systems; all ids equal baselines_b1_b2.json")

    b1 = {s: evaluate(split[s].y, *runs["B1"][None][s]) for s in SPLITS}
    rows = []
    for name, by_seed in runs.items():
        for seed, d in by_seed.items():
            for s in SPLITS:
                m = evaluate(split[s].y, *d[s])
                rows.append({"system": name, "seed": seed, "split": s,
                             "threshold": thr[name][str(seed)]["threshold"] if seed is not None else None, **m,
                             **{f"vs_b1_{k}": v for k, v in success_check(m, b1[s]).items()}})
    seeds_df = pd.DataFrame(rows)

    for s in SPLITS:
        assert (b1[s]["recall"], b1[s]["fpr"]) == (1.0, 1.0), f"B1 sanity failed on {s}"
        for name in ("B1", "B2"):
            got = seeds_df[(seeds_df.system == name) & (seeds_df.split == s)].iloc[0]
            assert all(abs(got[k] - base["systems"][name][s][k]) <= TOL for k in METRICS), f"{name} {s} differs"
    for name in B3_SYSTEMS:
        for r in b3["systems"][name]["runs"]:
            for s in SPLITS:
                got = seeds_df[(seeds_df.system == name) & (seeds_df.seed == r["seed"]) & (seeds_df.split == s)].iloc[0]
                assert all(abs(got[k] - v) <= TOL for k, v in r[s].items()), f"{name} seed {r['seed']} {s} != b3.json"
    log("checks: B1 recall 1 and FPR 1; B1/B2 equal baselines_b1_b2.json; B3 runs equal b3.json")

    table = summarise(seeds_df)
    seeds_df.to_csv(results / "main_table_seeds.csv", index=False)
    table.to_csv(results / "main_table.csv", index=False)
    table[table.system.isin(ABLATION)][["system", "split", "n_seeds", "upper_bound", "pr_auc_mean", "pr_auc_sd",
                                        "fpr_mean", "fpr_sd", "recall_mean", "recall_sd"]].to_csv(
        results / "ablation_context.csv", index=False)

    te, y = split["test"], split["test"].y.values
    idx = draws(te.repo_url.values, ev["bootstrap_n"], ev["bootstrap_seed"])
    boot, sliced = [], []
    for name, by_seed in runs.items():
        p = np.array([d["test"][0] for d in by_seed.values()])
        s = np.array([d["test"][1] for d in by_seed.values()], dtype=float)
        boot += bootstrap(name, y, p, s, idx, te.repo_url.nunique())
        if name in SLICED:
            sliced += slices(name, te, y, p, s)
        log(f"bootstrap done for {name}")
    pd.DataFrame(boot).to_csv(results / "bootstrap.csv", index=False)
    pd.DataFrame(sliced).to_csv(results / "slices.csv", index=False)

    op = {name: {str(seed): (lambda t95: {"threshold": t95, **{k: evaluate(y, (d["test"][1] >= t95).astype(int))[k]
                                                                for k in ("fpr", "recall")}})(
        pick_threshold(y, d["test"][1], ev["recall_at"])) for seed, d in runs[name].items()} for name in VERDICT}
    b3m_pr = float(seeds_df[(seeds_df.system == "B3-M") & (seeds_df.split == "test")].pr_auc.mean())
    file_pr = b3["file_size"]["test"]["pr_auc_smaller_file_first"]
    lp = results / "latency_summary.json"
    lat = {f"CB-{ev['latency']['variant']}": json.loads(lp.read_text(encoding="utf-8"))} if lp.exists() else {}
    b3l = next(iter(lat.values()), {}).get("b3_m")
    if isinstance(b3l, dict):  # eval/latency_b3.py, in ms; same limits as CodeBERT
        nfr = next(iter(lat.values()))["nfr"]
        med, p95 = b3l["median_ms"] / 1e3, b3l["p95_ms"] / 1e3
        lat["B3-M"] = {"all": {"median_mean": med, "p95_mean": p95},
                       "nfr": {"median_ok": med <= nfr["median_s"], "p95_ok": p95 <= nfr["p95_s"]}}
    write_json(results / "success_verdict.json",
               {"baseline_B1_test": b1["test"], "min_recall": min_recall, "recall_at": ev["recall_at"],
                "systems": {name: verdict(name, seeds_df, b1["test"], op[name], b3m_pr, file_pr, lat.get(name))
                            for name in VERDICT}})
    for name in ["B1", "B2", "B3-M", *VERDICT[:1]]:
        r = table[(table.system == name) & (table.split == "test")].iloc[0]
        log(f"{name} test: recall {r.recall_mean:.3f}, FPR {r.fpr_mean:.3f}, PR-AUC {r.pr_auc_mean:.3f}, "
            f"seeds passing {r.seeds_passing}/{r.n_seeds}")
    log(f"wrote thresholds.json, main_table.csv, main_table_seeds.csv, bootstrap.csv, ablation_context.csv, "
        f"slices.csv and success_verdict.json under {results}")


if __name__ == "__main__":
    main()
