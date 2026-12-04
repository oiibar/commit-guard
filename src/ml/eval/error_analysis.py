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

STAGE = "[eval/error_analysis]"
REP_SEED = 54
SYSTEMS = {"B3-M": "B3-M", "CB-V3": "V3_final"}
GROUPS = {"rule_id": "rule_id", "language": "language", "repo_url": "repo_url", "cwe": "cwe_rule"}
META = ["alert_id", "rule_id", "language", "repo_url", "path", "start_line", "end_line", "cwe_rule", "code_lines"]
TOP_N = 15
N_FP_CASES, N_FP_TOP = 50, 15
TEXT_CHARS = 900
SIZE_BINS = ["q1 smallest", "q2", "q3", "q4", "q5 largest"]


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def load_frame(interim: Path, processed: Path) -> pd.DataFrame:
    alerts = pd.read_parquet(interim / "alerts_labeled.parquet",
                             columns=["alert_id", "file_change_id", "repo_url", "language", "rule_id", "path",
                                      "start_line", "end_line", "message", "cwe_rule"])
    v3 = pd.read_parquet(processed / "inputs_V3.parquet", columns=["alert_id", "split", "text_b"])
    files = pd.read_parquet(interim / "files_clean.parquet", columns=["file_change_id", "code_lines"],
                            filters=[("file_change_id", "in", list(set(alerts.file_change_id)))])
    df = alerts.merge(v3, on="alert_id", validate="one_to_one").merge(files, on="file_change_id",
                                                                      validate="many_to_one")
    edges = np.quantile(df.code_lines[df.split == "train"], [0, 0.2, 0.4, 0.6, 0.8, 1])
    edges[0], edges[-1] = -np.inf, np.inf
    return df.assign(size_quintile=pd.cut(df.code_lines, edges, labels=SIZE_BINS))


def read_test(scores_dir: Path, stem: str, seed: int) -> pd.DataFrame:
    return pd.read_parquet(scores_dir / f"{stem}_seed{seed}_test.parquet",
                           columns=["alert_id", "y", "score"]).sort_values("alert_id", ignore_index=True)


def outcome(y: np.ndarray, score: np.ndarray, thr: float) -> np.ndarray:
    kept = score >= thr
    return np.select([(y == 1) & ~kept, (y == 1) & kept, (y == 0) & kept], ["FN", "TP", "kept_FP"], "hidden_FP")


def counts(name: str, te: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for by, col in GROUPS.items():
        total = te.groupby(col).size()
        for kind in ("FN", "kept_FP", "hidden_FP"):
            n = te[te.outcome == kind].groupby(col).size()
            rows += [{"system": name, "kind": kind, "group_by": by, "group": g, "n": int(c),
                      "n_group_total": int(total[g]), "share": c / total[g]} for g, c in n.items()]
    return pd.DataFrame(rows)


def confident_mistakes(name: str, te: pd.DataFrame, thr: float) -> pd.DataFrame:
    cols = META[:-1] +["score", "threshold", "label", "code_lines"]
    te = te.assign(threshold=thr, label=te.y)
    fp = te[te.y == 0].nlargest(TOP_N, "score").assign(kind="highest_score_FP")
    tp = te[te.y == 1].nsmallest(TOP_N, "score").assign(kind="lowest_score_TP")
    return pd.concat([fp, tp]).assign(system=name)[["system", "kind", *cols]]


def agreement(te: pd.DataFrame) -> pd.DataFrame:
    b_ok, c_ok = te.b3_pred == te.y, te.cb_pred == te.y
    te = te.assign(cell=np.select([b_ok & c_ok, b_ok, c_ok], ["both_right", "b3_right_cb_wrong", "cb_right_b3_wrong"],
                                  "both_wrong"))
    rows = []
    for by, col in (("all", None), ("y", "y"), ("language", "language"), ("size_quintile", "size_quintile")):
        groups = [("all", te)] if col is None else te.groupby(col, observed=True)
        for key, d in groups:
            c = d.cell.value_counts()
            rows.append({"group_by": by, "group": key,
                         **{k: int(c.get(k, 0)) for k in ("both_right", "b3_right_cb_wrong", "cb_right_b3_wrong",
                                                          "both_wrong")}, "n": len(d)})
    return pd.DataFrame(rows)


def bin_table(system: str, scope: str, binning: str, y: np.ndarray, s: np.ndarray) -> pd.DataFrame:
    if binning == "equal_width":
        b = pd.cut(s, np.linspace(0, 1, 11), include_lowest=True)
    else:
        b = pd.qcut(pd.Series(s).rank(method="first"), 10, labels=False)
    g = pd.DataFrame({"bin": b, "y": y, "s": s}).groupby("bin", observed=True)
    out = g.agg(n=("y", "size"), mean_score=("s", "mean"), observed_tp_share=("y", "mean")).reset_index()
    out["bin"] = out["bin"].astype(str)
    return out.assign(system=system, scope=scope, binning=binning)[
        ["system", "scope", "binning", "bin", "n", "mean_score", "observed_tp_share"]]


def reliability(system: str, per_seed: dict[int, pd.DataFrame]) -> pd.DataFrame:
    pooled = pd.concat(per_seed.values())
    rows = []
    for scope, d in ((f"pooled_{len(per_seed)}_seeds", pooled), (f"seed{REP_SEED}", per_seed[REP_SEED])):
        for binning in ("equal_width", "quantile"):
            rows.append(bin_table(system, scope, binning, d.y.values, d.score.values))
    return pd.concat(rows, ignore_index=True)


def fn_union(te: pd.DataFrame, per_seed: dict[int, pd.DataFrame], thr: dict) -> pd.DataFrame:
    hidden = pd.DataFrame({seed: (d.score.values < thr[str(seed)]["threshold"]) & (d.y.values == 1)
                           for seed, d in per_seed.items()}, index=te.alert_id.values)
    n = hidden.sum(axis=1)
    out = te[te.alert_id.isin(n[n > 0].index)].copy()
    for seed, d in per_seed.items():
        assert np.array_equal(d.alert_id.values, te.alert_id.values), f"seed {seed} ids differ from test frame"
    out["n_seeds_hidden"] =out.alert_id.map(n)
    out["seeds_hidden"] = out.alert_id.map(lambda a: " ".join(str(s) for s in hidden.columns[hidden.loc[a].values]))
    return out[[*META, "n_seeds_hidden", "seeds_hidden"]].sort_values(["n_seeds_hidden", "alert_id"],
                                                                      ascending=[False, True], ignore_index=True)


def pick_cases(te: pd.DataFrame, union: pd.DataFrame, seed: int) -> pd.DataFrame:
    kept = te[te.b3_outcome == "kept_FP"].sort_values(["b3_score", "alert_id"], ascending=[False, False])
    top, rest = kept.iloc[:N_FP_TOP], kept.iloc[N_FP_TOP:]
    pick = np.random.default_rng(seed).choice(len(rest), size=min(N_FP_CASES - N_FP_TOP, len(rest)), replace=False)
    fps = pd.concat([top.assign(kind="kept_FP_top"), rest.iloc[np.sort(pick)].assign(kind="kept_FP_random")])
    fns = te[te.alert_id.isin(union.alert_id)].assign(kind="FN_union")
    return pd.concat([fns, fps], ignore_index=True)


def case_block(r: pd.Series) -> str:
    head = (f"### alert {r.alert_id} | {r.kind} | B3-M score {r.b3_score:.4f} thr {r.b3_thr:.4f} | "
            f"CB-V3 score {r.cb_score:.4f} thr {r.cb_thr:.4f} | {r.rule_id} | {r.language} | {r.repo_url} | "
            f"{r.path}:{r.start_line}-{r.end_line} | code_lines {r.code_lines} | label {r.y} | cwe {r.cwe_rule}")
    text = str(r.text_b)[:TEXT_CHARS].replace("```", "'''")
    return f"{head}\n\nmessage: {r.message}\n\n```\n{text}\n```\n\ncause: \n"


def main(argv=None, frame: pd.DataFrame | None = None, results: Path | None = None, cfg: dict | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.parse_args(argv)
    cfg = cfg or utils.load_config()
    results = results or utils.ml_path(cfg["paths"]["results"])
    thr_path = results / "thresholds.json"
    assert thr_path.exists(), "thresholds.json must exist before test scores are read"
    thr = json.loads(thr_path.read_text(encoding="utf-8"))["systems"]
    if frame is None:
        frame = load_frame(utils.data_dir("interim", cfg), utils.data_dir("processed", cfg))
    ev, scores_dir = cfg["evaluation"], results / "scores"
    seeds = {"B3-M": cfg["seeds"], "CB-V3": ev["cb_seeds"]}
    te0 = frame[frame.split == "test"].sort_values("alert_id", ignore_index=True)
    per_seed = {n: {s: read_test(scores_dir, SYSTEMS[n], s) for s in seeds[n]} for n in SYSTEMS}

    te = te0.copy()
    for n, tag in (("B3-M", "b3"), ("CB-V3", "cb")):
        d, t = per_seed[n][REP_SEED], thr[n][str(REP_SEED)]["threshold"]
        assert np.array_equal(d.alert_id.values, te.alert_id.values), f"{n} ids differ from test frame"
        assert "y" not in te or np.array_equal(te.y.values, d.y.values), f"{n} labels differ from B3-M"
        te["y"] = d.y.values
        te[f"{tag}_score"], te[f"{tag}_thr"] = d.score.values, t
        te[f"{tag}_outcome"] = outcome(d.y.values, d.score.values, t)
        te[f"{tag}_pred"] = (d.score.values >= t).astype(int)
    out = results / "error_analysis"
    out.mkdir(parents=True, exist_ok=True)

    cnt, mist, rel = [], [], []
    for n, tag in (("B3-M", "b3"), ("CB-V3", "cb")):
        v = te.assign(score=te[f"{tag}_score"], outcome=te[f"{tag}_outcome"])
        cnt.append(counts(n, v))
        mist.append(confident_mistakes(n, v, thr[n][str(REP_SEED)]["threshold"]))
        rel.append(reliability(n, per_seed[n]))
        fn, fp = (v.outcome == "FN").sum(), (v.outcome == "kept_FP").sum()
        log(f"{n} seed {REP_SEED}: FN {fn}, kept FP {fp}, hidden FP {(v.outcome == 'hidden_FP').sum()}")
    pd.concat(cnt, ignore_index=True).to_csv(out / "counts.csv", index=False)
    pd.concat(mist, ignore_index=True).to_csv(out / "confident_mistakes.csv", index=False)
    pd.concat(rel, ignore_index=True).to_csv(out / "reliability.csv", index=False)
    agree = agreement(te)
    agree.to_csv(out / "b3_vs_cb.csv", index=False)

    union = fn_union(te0, per_seed["B3-M"], thr["B3-M"])
    union.to_csv(out / "fn_union.csv", index=False)
    cases = pick_cases(te, union, ev["bootstrap_seed"])
    blocks = [case_block(r) for _, r in cases.iterrows()]
    header = f"# Cases to read: {len(cases)} cases, B3-M seed {REP_SEED}\n\nFill the empty `cause:` line of each case.\n\n"
    (out / "cases_to_read.md").write_text(header + "\n".join(blocks), encoding="utf-8", newline="\n")
    cases[["alert_id", "kind"]].assign(cause="").to_csv(out / "cases_to_read.csv", index=False)
    log(f"fn_union {len(union)} TPs, cases_to_read {len(cases)} cases; wrote tables under {out}")


if __name__ == "__main__":
    main()
