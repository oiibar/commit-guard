"""Generate docs/06_ml/04_baselines/b3_report.md and figures 21-22 from results/b3.json (no hand-typed numbers)."""
from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd
from sklearn.metrics import precision_recall_curve

import utils
from report import COLORS, INK, MUTED, pct, style, table

PHASE = "04_baselines"
FIG21, FIG22 = "21_b3_feature_importance.png", "22_pr_b3.png"
COLS = ["recall", "precision", "f1", "fpr", "mcc", "pr_auc"]
LINE = {"B3-M": COLORS["TP"], "B3-A": COLORS["AMBIGUOUS"]}
RECALL_TARGET, FPR_TARGET = 0.95, 0.70
CFG_PAD = utils.load_config()["inputs"]["mask_pad"]


def figures(out: dict, base: dict, cfg: dict) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.8), facecolor="#fcfcfb")
    fig.subplots_adjust(wspace=0.6)
    for ax, name in zip(axes, ["B3-M", "B3-A"]):
        g = pd.Series(out["systems"][name]["gain_share"]).head(12)[::-1]
        ax.barh(g.index, g.values, color=LINE[name], height=0.7)
        ax.set_title(f"{name}: share of total gain, top 12", loc="left", color=INK, fontsize=10)
        style(ax)
        ax.grid(axis="y", visible=False)
    gm, ga = (pd.Series(out["systems"][n]["gain_share"]) for n in ("B3-M", "B3-A"))
    utils.save_figure(fig, FIG21, f"In B3-A, {ga.index[0]} carries {ga.iloc[0]:.0%} of the gain (it is the label rule); "
                      f"in B3-M the top feature, {gm.index[0]}, carries {gm.iloc[0]:.0%}.", cfg, phase=PHASE)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(6.5, 4.8), facecolor="#fcfcfb")
    for name, color in LINE.items():
        c = out["systems"][name]["test_curve_first_seed"]
        p, r, _ = precision_recall_curve(c["y"], c["s"])
        ax.plot(r, p, color=color, linewidth=2, label=f"{name} (seed {out['seeds'][0]})")
    b1, b2 = base["systems"]["B1"]["test"], base["systems"]["B2"]["test"]
    ax.scatter(b1["recall"], b1["precision"], s=200, facecolors="none", edgecolors=INK, linewidths=1.5, label="B1",
               zorder=3)
    ax.scatter(b2["recall"], b2["precision"], s=40, color=COLORS["FP"], marker="s", label="B2", zorder=4)
    m = out["systems"]["B3-M"]["summary"]["test"]
    ax.scatter(m["recall"]["mean"], m["precision"]["mean"], s=70, color=LINE["B3-M"], marker="D", zorder=4,
               edgecolors="#fcfcfb", linewidths=1.5, label="B3-M at val threshold (mean)")
    ax.axvline(RECALL_TARGET, color=MUTED, linewidth=1, linestyle="--")
    ax.set_xlabel("recall", color=INK)
    ax.set_ylabel("precision", color=INK)
    ax.set_title("Precision-recall on test", loc="left", color=INK)
    style(ax)
    ax.legend(frameon=False, fontsize=8, loc="upper right", bbox_to_anchor=(0.93, 0.9))
    utils.save_figure(fig, FIG22, f"On test, B3-M keeps recall {m['recall']['mean']:.3f} at precision "
                      f"{m['precision']['mean']:.3f}, against B1's {base['systems']['B1']['test']['precision']:.3f}; "
                      "B3-A is a perfect step because it reads the label rule.", cfg, phase=PHASE)
    plt.close(fig)


def ms(v: dict) -> str:
    return f"{v['mean']:.3f} ± {v['sd']:.3f}"


def result_rows(out: dict, base: dict, split: str) -> list[list]:
    rows = []
    for name in ("B3-M", "B3-M-nosize", "B3-A"):
        s = out["systems"][name]["summary"][split]
        rows.append([name, *(f"{s[k]['mean']:,.1f}" for k in ("tp", "fp", "tn", "fn")), *(ms(s[k]) for k in COLS),
                     ms(s["threshold"])])
    fixed = [("B4", out["B4"][split]), ("B1", base["systems"]["B1"][split]), ("B2", base["systems"]["B2"][split])]
    rows += [[name, *(f"{m[k]:,}" for k in ("tp", "fp", "tn", "fn")), *(f"{m[k]:.3f}" for k in COLS), "-"]
             for name, m in fixed]
    return rows


def write(out: dict, base: dict, trials: pd.DataFrame, path: Path) -> None:
    head = ["system", "TP", "FP", "TN", "FN", "Recall", "Precision", "F1", "FPR", "MCC", "PR-AUC", "threshold"]
    tun, sd = out["tuning"], out["sha256"]
    m, a = out["systems"]["B3-M"], out["systems"]["B3-A"]
    tm, ta = m["summary"]["test"], a["summary"]["test"]
    vm = m["summary"]["val"]
    cm, ca = m["success_check"], a["success_check"]
    nm = out["systems"]["B3-M-nosize"]
    tn_, cn = nm["summary"]["test"], nm["success_check"]
    gm = pd.Series(m["gain_share"])
    only_a = sorted(set(a["features"]) - set(m["features"]))
    train_gap = [r["train_pr_auc"] for r in m["runs"]]
    top = pd.concat([g.nlargest(5, "val_pr_auc") for _, g in trials.groupby("setting")])
    tun_rows = [[r.setting, int(r.trial), int(r.max_depth), f"{r.learning_rate:.3f}", int(r.min_child_weight),
                 f"{r.subsample:.2f}", f"{r.colsample_bytree:.2f}", int(r.best_iteration), f"{r.train_pr_auc:.3f}",
                 f"{r.val_pr_auc:.3f}"] for r in top.itertuples()]
    passes = tm["fpr"]["mean"] <= FPR_TARGET and tm["recall"]["mean"] >= RECALL_TARGET
    fs = out["file_size"]
    q = fs["tp_share_by_train_quintile"]
    fs_splits = ["train", "val", "test"]
    fs_rows = [[b, *(pct(q[s][b]) for s in fs_splits)] for b in q["train"]]
    md = f"""# B3 report: XGBoost on hand-made features

Generated by `models/xgb.py --stage final`; do not edit by hand. Raw numbers: `results/b3.json`, trials in `results/b3_tuning.csv`.

## 1. Setup

{table(["split", "alerts", "TP", "TP share"], [[s, f"{v['alerts']:,}", f"{v['tp']:,}", pct(v['tp'] / v['alerts'])] for s, v in out['rows'].items()])}

- Same rows as B1 and B2: test `alert_id` hash `{sd['test_alert_ids']}`, val `{sd['val_alert_ids']}` (asserted equal to `baselines_b1_b2.json`).
- Semgrep {out['semgrep']['version']}, rules commit `{out['semgrep']['rules_commit']}`; `inputs_V0.parquet` sha256 `{sd['inputs_V0.parquet']}`.
- Features, Setting M ({len(m['features'])}): {', '.join(f'`{f}`' for f in m['features'])}.
- Setting A adds {', '.join(f'`{f}`' for f in only_a)}, and reads the raw commit message; Setting M reads it with CVE and CWE ids masked. Diff size (`n_hunks`, `lines_added`, `lines_deleted`) is the whole-file total in both settings, so it does not depend on where the alert sits. B3-M-nosize is B3-M with the same parameters and without {', '.join(f'`{c}`' for c in out['ablation_drop'])}. The rule's own CWE (`cwe`) is Semgrep metadata and is used in both.
- `rule_rate` is the smoothed TP rate of the rule on train; train rows get out-of-fold values (`GroupKFold` on `group_id`), val and test get the full-train value.
- Search space: {', '.join(f'{k} {v[0]}–{v[1]}' for k, v in out['space'].items())}; {len(trials) // 2} random trials per setting, chosen by val PR-AUC with early stopping on val. Test rows are never loaded during tuning.
- Frozen parameters: M `{out['params']['M']}`; A `{out['params']['A']}`. {out['params_note']}
- Seeds {', '.join(map(str, out['seeds']))}. The threshold is picked per seed on val as the largest score that keeps recall ≥ {out['min_recall']} (Step 7.5) and applied unchanged to test.

## 2. Tuning (validation only)

{table(["setting", "trial", "max_depth", "learning_rate", "min_child_weight", "subsample", "colsample", "best iteration", "train PR-AUC", "val PR-AUC"], tun_rows)}

- Edge check: M {tun['M']['edge'] or 'none'}; A {tun['A']['edge'] or 'none'}.
- B3-M train PR-AUC over the final seeds: {min(train_gap):.3f}–{max(train_gap):.3f}, against val {vm['pr_auc']['mean']:.3f}.

## 3. Results

Test (headline):

{table(head, result_rows(out, base, 'test'))}

Validation:

{table(head, result_rows(out, base, 'val'))}

B3 values are mean ± SD over the {len(out['seeds'])} seeds (TP to FN are means). Validation was used for early stopping, trial choice and the threshold, so val numbers are optimistic; test is the unbiased one. B1, B2 and B4 are deterministic and have no score; their PR-AUC uses the 0/1 decision as the score.

## 4. Against the targets

Computed on the seed means; the last column counts the seeds that pass on their own.

| system | FPR reduction | recall drop (points) | result | seeds passing |
|---|---|---|---|---|
| B3-M | {pct(cm['fpr_reduction'])} | {cm['recall_drop_pp']:.1f} | **{'pass' if cm['passed'] else 'fail'}** | {m['seeds_passing']} of {len(out['seeds'])} |
| B3-M-nosize | {pct(cn['fpr_reduction'])} | {cn['recall_drop_pp']:.1f} | **{'pass' if cn['passed'] else 'fail'}** | {nm['seeds_passing']} of {len(out['seeds'])} |
| B3-A | {pct(ca['fpr_reduction'])} | {ca['recall_drop_pp']:.1f} | **{'pass' if ca['passed'] else 'fail'}** (shortcut, upper bound only) | {a['seeds_passing']} of {len(out['seeds'])} |

## 5. Leakage and importance

![Feature importance](figures/{FIG21})

- B4 ("alert overlaps a deleted line") scores recall {out['B4']['test']['recall']:.3f}, precision {out['B4']['test']['precision']:.3f} and FPR {out['B4']['test']['fpr']:.3f} on test. On TP/FP rows it is the label rule itself, so any input that shows the fix's changed lines can reproduce the label. B3-A does exactly that: `overlaps_change` carries {pd.Series(a['gain_share']).iloc[0]:.0%} of its gain and it is perfect from the first tree.
- Shuffled-label check (Setting M, best tuning trial, train labels shuffled before the rule rate is encoded): val PR-AUC {tun['M']['shuffled_val_pr_auc']:.3f}, against a val TP share of {tun['M']['val_tp_share']:.3f} and {tun['M']['val_pr_auc']:.3f} with real labels. The features do not carry the labels.
- In B3-M the top feature is `{gm.index[0]}` with {gm.iloc[0]:.0%} of the gain, followed by `{gm.index[1]}` ({gm.iloc[1]:.0%}) and `{gm.index[2]}` ({gm.iloc[2]:.0%}).
- File length is a large part of B3-M. Ranking alerts by file length (smaller file first) gives PR-AUC {fs['test']['pr_auc_smaller_file_first']:.3f} on test and {fs['val']['pr_auc_smaller_file_first']:.3f} on val, against {tm['pr_auc']['mean']:.3f} and {vm['pr_auc']['mean']:.3f} for B3-M. Without file length, B3-M-nosize reaches test PR-AUC {tn_['pr_auc']['mean']:.3f} and FPR {tn_['fpr']['mean']:.3f} ± {tn_['fpr']['sd']:.3f} at recall {tn_['recall']['mean']:.3f}. TP share by file-length quintile (edges from train):

{table(["file length", *fs_splits], fs_rows)}

  The TP share falls from small to large files in every split, so this is not a leak between splits. The likely reason is the label itself: a fix usually deletes a larger share of a small file, so an alert there is more often on a deleted line. That is a property of fix commits (D.1, D.2), not of the flagged code.
- The test set is concentrated: the largest file holds {pct(fs['test']['largest_file_share'])} of test alerts (val {pct(fs['val']['largest_file_share'])}), so the test numbers rest on a few files.

![Precision-recall on test](figures/{FIG22})

## 6. Analysis

B3-M keeps recall {tm['recall']['mean']:.3f} on test and cuts FPR to {tm['fpr']['mean']:.3f} ± {tm['fpr']['sd']:.3f}, so on the seed mean it {'meets' if passes else 'does not meet'} the targets (FPR ≤ {FPR_TARGET}, recall ≥ {RECALL_TARGET}). Its PR-AUC of {tm['pr_auc']['mean']:.3f} is about {tm['pr_auc']['mean'] / out['rows']['test']['tp'] * out['rows']['test']['alerts']:.0f} times the test TP share. The pass is fragile: only {m['seeds_passing']} of {len(out['seeds'])} seeds pass on their own (test FPR per seed: {', '.join(f"{r['test']['fpr']:.2f}" for r in m['runs'])}), and on val the mean FPR is {vm['fpr']['mean']:.3f}. The top features are `{gm.index[0]}` and `{gm.index[1]}`, the file length and how many lines the fix deletes from it. Ranking by file length alone reaches test PR-AUC {fs['test']['pr_auc_smaller_file_first']:.3f}, and without file length B3-M drops to {tn_['pr_auc']['mean']:.3f} and misses the recall target. Much of what B3-M learns is a property of fix commits, not of the flagged code, and it may not hold on ordinary commits (D.2).

B3-A and B4 are perfect because the label is defined by the changed lines. They are upper bounds that show the shortcut, not results. For CodeBERT this sets a higher bar than B1: the V3 model has to beat B3-M on test FPR at recall ≥ {RECALL_TARGET}, otherwise its extra cost is not justified.{' The supervisor should be told that a cheap model already meets the target on the seed mean, though not on every seed.' if passes else ''}

## 7. Not done here

- Step 6.4: one combined B1–B4 table, the PR plot with all baselines, and the supervisor note.
- Latency of B3 and the serving path.
- CodeBERT V0–V3 and the ablation (Phase 7).
"""
    path.write_text(md, encoding="utf-8", newline="\n")
