from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, precision_recall_curve, roc_curve

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "features", ML_ROOT / "labeling", ML_ROOT / "baselines"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import utils
from eval import latency, main_table
from labeling.report import COLORS, INK, MUTED, pct, style, table

STAGE = "[eval/phase8_report]"
CB_PHASE, EV_PHASE = "05_codebert", "06_evaluation"
FIGS = {"ablation": "23_context_ablation.png", "pr": "24_pr_test.png", "fpr": "25_fpr_vs_recall.png",
        "latency": "26_latency_by_alerts.png", "reliability": "27_reliability.png", "slices": "28_slices.png"}
B3, CB = COLORS["TP"], COLORS["FP"]
ORDER = ["B1", "B2", "B4", "B5-rule", "B6-size", "B3-M", "B3-M-nosize", "B3-A", "CB-V0", "CB-V1", "CB-V2", "CB-V3", "CB-control"]
PLAN_SPREAD = 0.05
FPR_TARGET, RECALL_TARGET = 0.70, 0.95


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def js(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def ms(mean: float, sd: float) -> str:
    return f"{mean:.3f} ± {sd:.3f}"


def b3_latency(v) -> str:
    if not isinstance(v, dict):
        return str(v)
    return (f"median {v['median_ms']:.0f} ms, p95 {v['p95_ms']:.0f} ms per commit over {v['n_commits']} test commits "
            f"({v['median_ms_per_alert']:.1f} ms per alert; {v['scope']})")


def verdict_word(v) -> str:
    return "not measured" if v is None else "pass" if v else "fail"


def meta_runs(R: Path) -> list[dict]:
    runs = []
    for f in sorted((R / "scores").glob("*_meta.json")):
        d = js(f)
        if d["stage"] != "smoke":
            runs.append({**d, "best_val": max(d["val_pr_auc_by_epoch"])})
    return runs


def gpu_hours(runs: list[dict], check512: dict) -> dict:
    tune = sum(r["wall_s"] for r in runs if r["stage"] == "tune")
    checks = sum(r["wall_s"] for r in runs if r["shuffled_labels"]) + check512["wall_s"]
    final = sum(r["wall_s"] for r in runs if r["stage"] == "run" and not r["shuffled_labels"])
    return {"tuning": tune / 3600, "final": final / 3600, "checks": checks / 3600,
            "all": (tune + final + checks) / 3600}


def val_stats(R: Path, variant: str, seeds: list[int]) -> pd.DataFrame:
    rows = []
    for s in seeds:
        v = pd.read_parquet(R / "scores" / f"{variant}_final_seed{s}_val.parquet", columns=["score"]).score
        rows.append([s, v.min(), v.max(), v.round(4).nunique()])
    return pd.DataFrame(rows, columns=["seed", "min", "max", "unique"])


def codebert_md(R: Path, cfg: dict) -> str:
    m, ev = cfg["model"], cfg["evaluation"]
    seeds = ev["cb_seeds"]
    runs = meta_runs(R)
    by = {r["name"]: r for r in runs}
    f512 = js(next((R / "scores" / "len512_check").glob("*_meta.json")))
    f512 = {"val": max(f512["val_pr_auc_by_epoch"]), "wall_s": f512["wall_s"]}
    hours = gpu_hours(runs, f512)
    ab = pd.read_csv(R / "ablation_context.csv").set_index(["system", "split"])
    fs = js(R / "b3.json")["file_size"]
    shuf = next(r for r in runs if r["shuffled_labels"])
    cb_best = {s: ab.loc[(ab.index.get_level_values(0).str.startswith("CB-")) & (ab.index.get_level_values(1) == s),
                         "pr_auc_mean"].max() for s in ("val", "test")}
    file_wins = all(fs[s]["pr_auc_smaller_file_first"] > cb_best[s] for s in ("val", "test"))
    same = next(r for r in runs if r["stage"] == "tune" and (r["lr"], r["cw_power"], r["max_len"], r["seed"]) ==
                (m["lr"], m["cw_power"], m["max_len"], m["tune_seed"]))
    f20 = by[f"V3_final_seed{m['tune_seed']}"]
    stats = val_stats(R, "V3", seeds)
    stats["val_pr_auc"] = [by[f"V3_final_seed{s}"]["best_val"] for s in seeds]
    chosen = int(stats.loc[stats.val_pr_auc.idxmax(), "seed"])
    cs = stats[stats.seed == chosen].iloc[0]
    others = stats[stats.seed != chosen]
    variants = ["CB-V0", "CB-V1", "CB-V3", "CB-control", "CB-V2"]
    abl_rows = [[v.replace("CB-", "") + (" (upper bound)" if bool(ab.loc[(v, "test"), "upper_bound"]) else ""),
                 *(ms(ab.loc[(v, s), "pr_auc_mean"], ab.loc[(v, s), "pr_auc_sd"]) for s in ("val", "test"))]
                for v in variants]
    core = ["CB-V0", "CB-V1", "CB-V3"]
    gap = {s: ab.loc[[(v, s) for v in core], "pr_auc_mean"].agg(lambda x: x.max() - x.min()) for s in ("val", "test")}
    top_sd = {s: ab.loc[[(v, s) for v in core], "pr_auc_sd"].max() for s in ("val", "test")}
    inside = all(gap[s] <= top_sd[s] for s in gap)
    flips = ""
    fin = R / "models" / Path(m["final_dir"]).name / "commit_guard.json"
    if fin.exists():
        card = js(fin)
        lo, hi = card["val_score_range"]
        rc = card["reload_check"]
        final = (f"- `{card['name']}` ({card['base_model']}, variant {card['variant']}, seed {card['seed']}): threshold "
                 f"{card['threshold']:.4f} from val, val recall {card['val_recall_at_threshold']:.3f}, val PR-AUC "
                 f"{card['val_pr_auc']:.3f}.\n- Reloaded on CPU, the largest score difference on {rc['rows']} test rows is "
                 f"{rc['max_abs_diff']:.1e} (tolerance {rc['tolerance']:g}).")
        if rc["decisions_changed"] > 0:
            flips = (f"\n- {rc['decisions_changed']} of {rc['rows']} keep or hide decisions change on CPU reload, because the "
                     f"score range ({hi - lo:.4f}) is only about {(hi - lo) / rc['max_abs_diff']:.0f} times the largest "
                     "difference. Test numbers use the GPU scores.")
    else:
        log(f"missing {fin}, final model block left as a note")
        final = "- `commit_guard.json` was not found. Run `models/final_model.py`."
    device = by[f"V3_final_seed{chosen}"]["device"]
    return f"""# CodeBERT report: V0 to V3 and control

Generated by `eval/phase8_report.py`. Raw numbers: `results/scores/*_meta.json`, `results/ablation_context.csv`.

## Key findings

- The gaps between V0, V1 and V3 are {'inside' if inside else 'not inside'} the seed SD ({gap['test']:.3f} against {top_sd['test']:.3f} on test), so context {'adds nothing measurable' if inside else 'changes the score'}.
- Ranking by file length alone gives test PR-AUC {fs['test']['pr_auc_smaller_file_first']:.3f}; the best CodeBERT variant gives {cb_best['test']:.3f}. {'File length beats every CodeBERT variant on val and test.' if file_wins else 'File length does not beat every CodeBERT variant on val and test.'}
- Seed {m['tune_seed']}: the tuning run reached val PR-AUC {same['best_val']:.3f} and the final run with the same settings {f20['best_val']:.3f}. The likely cause is non-deterministic fp16 training, which is not proven.
- The saved model (seed {chosen}) gives {int(cs['unique'])} distinct scores at 4 decimals, against {' and '.join(str(int(u)) for u in others['unique'])} for the other seeds.
- With max_len 512, V3 reaches val PR-AUC {f512['val']:.3f} in {f512['wall_s'] / 3600:.2f} GPU hours, {'below' if f512['val'] < same['best_val'] else 'above'} the {same['best_val']:.3f} of the matching 256-token tuning run ({same['wall_s'] / 3600:.2f} hours) and {'below' if f512['val'] < f20['best_val'] else 'above'} the {f20['best_val']:.3f} of the final 256-token run. One run per length cannot separate the two, so max_len stays {m['max_len']} for cost.

## Method

- `{m['name']}`, fp16 on {device}, max_len {m['max_len']}, seeds {', '.join(map(str, seeds))}, {hours['all']:.1f} GPU hours in total.
- Frozen: learning rate {m['lr']:g}, {m['epochs']} epochs, batch size {m['batch_size']}, warm-up {m['warmup']}, weight decay {m['weight_decay']}, patience {m['patience']}, class-weight power {m['cw_power']:g}.
- V0 reads the alert, V1 adds the function, V3 adds the masked diff and message. The control reads V2 inputs with another commit's diff and message.
- Shuffled labels: V3 reaches val PR-AUC {shuf['best_val']:.3f}, against a val TP share of {shuf['tp_share']['val']:.3f}.

## Results

{table(["variant", f"val PR-AUC (mean ± SD, {len(seeds)} seeds)", "test PR-AUC"], abl_rows)}

![Context ablation](figures/{FIGS['ablation']})

{final}

## Limits

- V2 reads the label rule, so it is an upper bound and not a result.
- The saved model is the V3 run with the highest val PR-AUC, chosen before test was opened.{flips}
"""


def main_md(R: Path, cfg: dict) -> str:
    ev = cfg["evaluation"]
    mt = pd.read_csv(R / "main_table.csv")
    mt = mt[mt.split == "test"].set_index("system")
    boot = pd.read_csv(R / "bootstrap.csv")
    ver = js(R / "success_verdict.json")["systems"]
    cb, b3 = ver["CB-V3"], ver["B3-M"]
    assert b3["passed"]["fpr_recall_on_mean"] and not cb["passed"]["fpr_recall_on_mean"] and cb["seeds_passing"] == 0
    rows = []
    for s in ORDER:
        r = mt.loc[s]
        rows.append([s + (" (upper bound)" if r.upper_bound else ""),
                     *(ms(r[f"{k}_mean"], r[f"{k}_sd"]) for k in ("recall", "precision", "fpr", "pr_auc")),
                     f"{int(r.seeds_passing)} of {int(r.n_seeds)}"])
    crit = [("FPR and recall rule on the seed mean", "fpr_recall_on_mean"),
            ("rule on the worst seed", "fpr_recall_worst_seed"), ("PR-AUC above B3-M", "pr_auc_above_b3m"), ("PR-AUC above file length alone", "pr_auc_above_file_length"),
            ("latency limits", "latency")]
    vrows = [[n, verdict_word(cb["passed"][k]), "n/a" if k == "pr_auc_above_b3m" else verdict_word(b3["passed"][k])]
             for n, k in crit]
    ci = []
    for s in ("B3-M", "CB-V3"):
        b = boot[boot.system == s].set_index("metric")
        ci.append(f"{s} " + ", ".join(f"{n} {b.loc[k, 'point']:.3f} ({b.loc[k, 'ci_low']:.3f} to {b.loc[k, 'ci_high']:.3f})"
                                      for k, n in (("recall", "recall"), ("fpr", "FPR"), ("pr_auc", "PR-AUC"))))
    fr = "fpr_at_recall_0.95_test_operating_point"
    sl = pd.read_csv(R / "slices.csv")
    lang = sl[sl.slice == "language"].pivot(index="value", columns="system", values="fpr")
    ln = sl[(sl.slice == "language") & (sl.system == "B3-M")].set_index("value")
    lrows = [[v, int(ln.loc[v, "n"]), int(ln.loc[v, "n_pos"]), f"{lang.loc[v, 'B3-M']:.3f}", f"{lang.loc[v, 'CB-V3']:.3f}"]
             for v in lang.index]
    return f"""# Main results: final evaluation on test

Generated by `eval/phase8_report.py`. Raw numbers: `results/main_table.csv`, `bootstrap.csv`, `success_verdict.json`, `slices.csv`.

## Key findings

- CB-V3 fails the FPR and recall rule on the seed mean and on every seed (FPR {mt.loc['CB-V3', 'fpr_mean']:.3f}, PR-AUC {mt.loc['CB-V3', 'pr_auc_mean']:.3f}); B3-M passes on the seed mean, {'passes' if b3['passed']['fpr_recall_worst_seed'] else 'fails'} on the worst seed and passes alone on {b3['seeds_passing']} of {b3['n_seeds']} seeds (FPR {mt.loc['B3-M', 'fpr_mean']:.3f}, PR-AUC {mt.loc['B3-M', 'pr_auc_mean']:.3f}).
- At recall {ev['recall_at']} on the test scores, FPR is {ms(b3[fr]['mean'], b3[fr]['sd'])} for B3-M and {ms(cb[fr]['mean'], cb[fr]['sd'])} for CB-V3. This needs the test labels and is not a usable threshold.
- 95% bootstrap intervals over repositories: {'; '.join(ci)}.
- B6-size, which only ranks alerts by file length (smaller file first), also meets the rule (FPR {mt.loc['B6-size', 'fpr_mean']:.3f}, recall {mt.loc['B6-size', 'recall_mean']:.3f}, PR-AUC {mt.loc['B6-size', 'pr_auc_mean']:.3f}); B5-rule, the train precision of each Semgrep rule alone, does not (PR-AUC {mt.loc['B5-rule', 'pr_auc_mean']:.3f}). Much of B3-M's gain is file length, a property of fix commits.
- CodeBERT V3 is a negative result: it keeps recall and removes few false alarms.

## Method

- Thresholds are picked on val and applied unchanged to test; mean ± SD over seeds ({cb['n_seeds']} for CodeBERT, {b3['n_seeds']} for B3); upper bounds read the changed lines of the fix and are not results.

## Results

{table(["system", "recall", "precision", "FPR", "PR-AUC", "seeds passing"], rows)}

{table(["criterion", "CB-V3", "B3-M"], vrows)}

{table(["language", "alerts", "TP", "B3-M FPR", "CB-V3 FPR"], lrows)}

## Limits

- B3-M latency comes from `eval/latency_b3.py` (see `latency.md`); B5-rule and B6-size are deterministic, one run each.
"""


def latency_md(R: Path, cfg: dict) -> str:
    s = js(R / "latency_summary.json")
    lat = pd.read_csv(R / "latency.csv")
    a, nfr = s["all"], s["nfr"]
    pp = a["per_pass"]
    edges = cfg["evaluation"]["latency"]["alert_bins"]
    big = lat.n_alerts > edges[-1]
    over = lat.t_total > nfr["p95_s"]
    fast = min(pp, key=lambda k: pp[k]["median"])
    wide = s["pass_median_rel_spread"] > PLAN_SPREAD
    ty = s["typical"]
    bins = [[k, v["n_commits"], f"{v['median']:.2f}", f"{v['p95']:.2f}"] for k, v in s["by_alert_bin"].items()]
    checks = [["median", nfr["median_s"], f"{a['median_mean']:.2f}", verdict_word(nfr["median_ok"])],
              ["p95", nfr["p95_s"], f"{a['p95_mean']:.2f}", verdict_word(nfr["p95_ok"])],
              ["median against the ML budget", s["budget_median_s"], f"{a['median_mean']:.2f}",
               verdict_word(s["median_within_budget"])]]
    spread = (f"\n- Pass {fast} was faster (median {pp[fast]['median']:.2f} s). The pass medians differ by "
              f"{pct(s['pass_median_rel_spread'])}, above the {pct(PLAN_SPREAD)} planned, so the figures are slightly "
              "pessimistic.") if wide else ""
    return f"""# Latency of the CodeBERT V3 model on CPU

Generated by `eval/phase8_report.py`. Raw numbers: `results/latency.csv`, `latency_summary.json`.

## Key findings

- The median is {a['median_mean']:.2f} s against a limit of {nfr['median_s']} s, and the p95 is {a['p95_mean']:.1f} s against {nfr['p95_s']} s.
- Time grows with the number of alerts, because each alert is one model input.
- Commits with more than {edges[-1]} alerts exceed the p95 limit in {pct(over[big].mean())} of requests, against {pct(over[~big].mean())} of the others.
- Commits with at most {s['typical_max_changed_lines']} changed lines ({ty['n_commits']} commits) have median {ty['median_mean']:.2f} s and p95 {ty['p95_mean']:.2f} s.

## Method

- One request is one test commit with all its alerts, {a['n_commits']} commits, {len(pp)} passes. Only the ML part is timed: inputs, tokenizing and batched inference of the V3 seed-54 model.
- Hardware: {', '.join(f'{k} {v}' for k, v in s['hardware'].items())}.

## Results

{table(["check", "limit (s)", "measured (s)", "result"], checks)}

{table(["alerts", "commits", "median (s)", "p95 (s)"], bins)}

Cold start takes {s['cold_start_s']:.2f} s and loading the model takes {s['model_load_s']:.2f} s.

## Limits

- B3-M latency: {b3_latency(s['b3_m'])}. Semgrep time: {s['semgrep']}.{spread}
"""


def error_md(R: Path, cfg: dict, tags_path: Path, notes_path: Path) -> str:
    ea = R / "error_analysis"
    c = pd.read_csv(ea / "counts.csv")
    tags = pd.read_csv(tags_path)
    rel = pd.read_csv(ea / "reliability.csv")
    ag = pd.read_csv(ea / "b3_vs_cb.csv")
    tot = c[c.group_by == "language"].groupby(["system", "kind"]).n.sum().unstack()
    trows = [[i, *(int(tot.loc[i, k]) for k in ("FN", "hidden_FP", "kept_FP"))] for i in tot.index]
    ct = pd.crosstab(tags.cause, tags.kind, margins=True, margins_name="total")
    ctab = [[i, *ct.loc[i].tolist()] for i in ct.index]
    near = tags[tags.note.str.contains("near-miss", na=False)]
    b = rel[(rel.system == "B3-M") & (rel.scope == f"pooled_{len(cfg['seeds'])}_seeds") & (rel.binning == "equal_width")]
    over = int((b.observed_tp_share < b.mean_score).sum())
    topbin = b.iloc[-1]
    a = ag[ag.group_by == "all"].iloc[0]
    notes = notes_path.read_text(encoding="utf-8") if notes_path.exists() else ""
    if not notes:
        log(f"missing {notes_path}")
    return f"""# Error analysis

Generated by `eval/phase8_report.py`. The example cases and future work come from `error_analysis_notes.md`, written by hand. Raw numbers: `results/error_analysis/`.

## Key findings

- B3-M is overconfident: its observed TP share is below the mean score in {over} of {len(b)} bins, and in the top bin the mean score is {topbin.mean_score:.3f} against an observed TP share of {topbin.observed_tp_share:.3f}.
- At their own val thresholds, both models are right on {int(a.both_right)} alerts and wrong on {int(a.both_wrong)}. B3-M alone is right on {int(a.b3_right_cb_wrong)} and CB-V3 alone on {int(a.cb_right_b3_wrong)}.
- Most tagged causes are a property of the file, not of the flagged line.

## Method

- Counts are for seed 54 on test. FN is a real alert the model hides, kept FP a false alarm still shown, hidden FP a false alarm removed.
- {len(tags)} B3-M cases were read: the most confident false alarms, the missed real alerts, and a random sample of kept false alarms.

## Results

{table(["system", "FN", "hidden FP", "kept FP"], trows)}

{table(["cause", *ct.columns.tolist()], ctab)}

## Limits

- Labels are automatic. {len(near)} read cases may be label near-misses (alert ids {', '.join(map(str, near.alert_id))}), so some kept false alarms may be correct alerts.

{notes}"""


def fig_ablation(R: Path, cfg: dict) -> None:
    ab = pd.read_csv(R / "ablation_context.csv").set_index(["system", "split"])
    vs = ["CB-V0", "CB-V1", "CB-V3", "CB-control", "CB-V2"]
    fig, ax = plt.subplots(figsize=(7.5, 4.5), facecolor="#fcfcfb")
    w = 0.38
    for i, (split, color) in enumerate((("val", COLORS["AMBIGUOUS"]), ("test", B3))):
        x = np.arange(len(vs)) + (i - 0.5) * w
        y = [ab.loc[(v, split), "pr_auc_mean"] for v in vs]
        e = [ab.loc[(v, split), "pr_auc_sd"] for v in vs]
        bars = ax.bar(x, y, w * 0.9, yerr=e, capsize=3, color=color, label=split, error_kw={"ecolor": INK, "lw": 1})
        bars[-1].set_hatch("//")
        bars[-1].set_edgecolor("#fcfcfb")
    ax.set_xticks(range(len(vs)), [v.replace("CB-", "") + ("\n(upper bound)" if v == "CB-V2" else "") for v in vs])
    ax.set_ylabel("PR-AUC", color=INK)
    ax.set_title("Context ablation, mean ± SD over seeds", loc="left", color=INK)
    style(ax)
    ax.grid(axis="x", visible=False)
    ax.legend(frameon=False, loc="upper left")
    core = ab.loc[[(v, "test") for v in vs[:3]], "pr_auc_mean"]
    utils.save_figure(fig, FIGS["ablation"], f"Test PR-AUC of V0, V1 and V3 lies between {core.min():.3f} and "
                      f"{core.max():.3f}, inside the seed SD, and the control scores "
                      f"{ab.loc[('CB-control', 'test'), 'pr_auc_mean']:.3f}; only V2, which leaks the label rule, is higher.",
                      cfg, phase=CB_PHASE)
    plt.close(fig)


def curves(R: Path) -> dict:
    main_table.GATE["thresholds"] = R / "thresholds.json"
    out = {}
    for name, f in (("B3-M", "B3-M_seed54_test"), ("CB-V3", "V3_final_seed54_test")):
        d = main_table.read_scores(R / "scores" / f"{f}.parquet")
        out[name] = (d.y.to_numpy(), d.score.to_numpy())
    return out


def fig_curves(R: Path, cfg: dict) -> None:
    cv = curves(R)
    col = {"B3-M": B3, "CB-V3": CB}
    b1 = js(R / "baselines_b1_b2.json")["systems"]["B1"]["test"]
    fig, ax = plt.subplots(figsize=(6.5, 4.8), facecolor="#fcfcfb")
    for n, (y, s) in cv.items():
        p, r, _ = precision_recall_curve(y, s)
        ax.plot(r, p, color=col[n], linewidth=2, label=f"{n} (seed 54)")
    ax.axhline(b1["precision"], color=MUTED, linestyle="--", linewidth=1, label="B1 (keep every alert)")
    ax.axvline(RECALL_TARGET, color=MUTED, linewidth=1, linestyle=":")
    ax.set_xlabel("recall", color=INK)
    ax.set_ylabel("precision", color=INK)
    ax.set_title("Precision-recall on test", loc="left", color=INK)
    style(ax)
    ax.legend(frameon=False, fontsize=8, loc="upper right")
    ap = {n: average_precision_score(y, s) for n, (y, s) in cv.items()}
    utils.save_figure(fig, FIGS["pr"], f"On test, B3-M holds precision well above B1's {b1['precision']:.3f} at high recall; "
                      f"CB-V3 seed 54 stays much lower (PR-AUC {ap['B3-M']:.2f} against {ap['CB-V3']:.2f}).",
                      cfg, phase=EV_PHASE)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(6.5, 4.8), facecolor="#fcfcfb")
    ax.fill_between([RECALL_TARGET, 1], 0, FPR_TARGET, color=COLORS["AMBIGUOUS"], alpha=0.25, label="success region")
    at = {}
    for n, (y, s) in cv.items():
        fpr, tpr, _ = roc_curve(y, s)
        ax.plot(tpr, fpr, color=col[n], linewidth=2, label=f"{n} (seed 54)")
        at[n] = float(fpr[np.searchsorted(tpr, RECALL_TARGET)])
    ax.scatter([1], [1], s=60, color=INK, marker="s", label="B1", zorder=3)
    ax.set_xlim(0.5, 1.01)
    ax.set_xlabel("recall", color=INK)
    ax.set_ylabel("false positive rate", color=INK)
    ax.set_title("FPR against recall on test", loc="left", color=INK)
    style(ax)
    ax.legend(frameon=False, fontsize=8, loc="center left")
    utils.save_figure(fig, FIGS["fpr"], f"At recall {RECALL_TARGET}, B3-M seed 54 shows FPR {at['B3-M']:.2f} on test and CB-V3 "
                      f"{at['CB-V3']:.2f}; only B3-M reaches the shaded success region (FPR at most {FPR_TARGET}).",
                      cfg, phase=EV_PHASE)
    plt.close(fig)


def fig_latency(R: Path, cfg: dict) -> None:
    lat = pd.read_csv(R / "latency.csv")
    s = js(R / "latency_summary.json")
    edges = cfg["evaluation"]["latency"]["alert_bins"]
    labels = latency.bin_labels(edges)
    lat["bin"] = pd.cut(lat.n_alerts, [0, *edges, np.inf], labels=labels)
    fig, ax = plt.subplots(figsize=(6.5, 4.5), facecolor="#fcfcfb")
    ax.boxplot([lat.t_total[lat.bin == b] for b in labels], tick_labels=labels, patch_artist=True, showfliers=True,
               boxprops={"facecolor": B3, "alpha": 0.6}, medianprops={"color": INK}, flierprops={"markersize": 3})
    ax.set_yscale("log")
    ax.axhline(s["nfr"]["p95_s"], color=CB, linestyle="--", linewidth=1, label="p95 limit")
    ax.set_xlabel("alerts in the commit", color=INK)
    ax.set_ylabel("time per request (s, log scale)", color=INK)
    ax.set_title("ML latency by alert count", loc="left", color=INK)
    style(ax)
    ax.legend(frameon=False, loc="upper left")
    b = s["by_alert_bin"]
    utils.save_figure(fig, FIGS["latency"], f"Median time grows from {b[labels[0]]['median']:.1f} s for one alert to "
                      f"{b[labels[-1]]['median']:.0f} s above {edges[-1]} alerts, and the largest commits pass the p95 limit.",
                      cfg, phase=EV_PHASE)
    plt.close(fig)


def fig_reliability(R: Path, cfg: dict) -> None:
    rel = pd.read_csv(R / "error_analysis" / "reliability.csv")
    fig, ax = plt.subplots(figsize=(5.5, 5), facecolor="#fcfcfb")
    ax.plot([0, 1], [0, 1], color=MUTED, linestyle="--", linewidth=1, label="calibrated")
    top = {}
    seeds = {"B3-M": len(cfg["seeds"]), "CB-V3": len(cfg["evaluation"]["cb_seeds"])}
    for n, color in (("B3-M", B3), ("CB-V3", CB)):
        scope = f"pooled_{seeds[n]}_seeds"
        r = rel[(rel.system == n) & (rel.scope == scope) & (rel.binning == "equal_width")]
        ax.plot(r.mean_score, r.observed_tp_share, color=color, marker="o", linewidth=2, label=n)
        top[n] = r.iloc[-1]
    ax.set_xlabel("mean score in bin", color=INK)
    ax.set_ylabel("observed TP share in bin", color=INK)
    ax.set_title("Reliability on test", loc="left", color=INK)
    style(ax)
    ax.legend(frameon=False, loc="upper left")
    t = top["B3-M"]
    utils.save_figure(fig, FIGS["reliability"], f"B3-M is overconfident: in its top bin the mean score is {t.mean_score:.2f} "
                      f"and the observed TP share is {t.observed_tp_share:.2f}. The CB-V3 curve does not follow its scores, so they are not "
                      "a usable probability.", cfg, phase=EV_PHASE)
    plt.close(fig)


def fig_slices(R: Path, cfg: dict) -> None:
    sl = pd.read_csv(R / "slices.csv")
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.8), facecolor="#fcfcfb")
    fig.subplots_adjust(wspace=0.7)
    gaps = []
    for ax, key, title in zip(axes, ("language", "repo_url"), ("by language", "by repository")):
        d = sl[sl.slice == key].pivot(index="value", columns="system", values="fpr").sort_values("B3-M")
        d.index = [i.rstrip("/").split("/")[-1] for i in d.index]
        y = np.arange(len(d))
        ax.barh(y - 0.2, d["B3-M"], 0.4, color=B3, label="B3-M")
        ax.barh(y + 0.2, d["CB-V3"], 0.4, color=CB, label="CB-V3")
        ax.set_yticks(y, d.index)
        ax.set_xlim(0, 1.05)
        ax.set_xlabel("FPR at the val threshold", color=INK)
        ax.set_title(f"FPR {title}", loc="left", color=INK, fontsize=10)
        style(ax)
        ax.grid(axis="y", visible=False)
        gaps.append((d["B3-M"].min(), d["B3-M"].max()))
    axes[0].legend(frameon=False, fontsize=8, loc="lower right")
    utils.save_figure(fig, FIGS["slices"], f"B3-M FPR runs from {gaps[1][0]:.2f} to {gaps[1][1]:.2f} across repositories and "
                      f"from {gaps[0][0]:.2f} to {gaps[0][1]:.2f} across languages; CB-V3 is near 1 almost everywhere.",
                      cfg, phase=EV_PHASE)
    plt.close(fig)


def main(argv=None, cfg=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--no-figures", action="store_true")
    args = ap.parse_args(argv)
    cfg = cfg or utils.load_config()
    R = utils.ml_path(cfg["paths"]["results"])
    ev_dir = utils.docs_dir(EV_PHASE)
    if not args.no_figures:
        for f in (fig_ablation, fig_curves, fig_latency, fig_reliability, fig_slices):
            f(R, cfg)
        log(f"figures written: {', '.join(FIGS.values())}")
    outs = {utils.docs_dir(CB_PHASE) / "codebert_report.md": codebert_md(R, cfg),
            ev_dir / "main_results.md": main_md(R, cfg), ev_dir / "latency.md": latency_md(R, cfg),
            ev_dir / "error_analysis.md": error_md(R, cfg, ev_dir / "case_tags.csv", ev_dir / "error_analysis_notes.md")}
    for path, text in outs.items():
        path.write_text(text, encoding="utf-8", newline="\n")
        log(f"wrote {path}")


if __name__ == "__main__":
    main()
