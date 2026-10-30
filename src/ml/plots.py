"""Figures for the report, built ONLY from files written by run_pilot.py.

Usage:
    python src/ml/plots.py --results src/ml/results
Writes fig1_class_balance.png, fig2_baselines.png, fig3_pr_curve.png into --results.
"""
import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import precision_recall_curve

TP_C, FP_C = "#2E3A6E", "#C9CED8"


def class_balance(summary, out):
    splits = [s for s in ("train", "val", "test") if s in summary["by_split"]]
    tp = [summary["by_split"][s]["tp"] for s in splits]
    fp = [summary["by_split"][s]["alerts"] - summary["by_split"][s]["tp"] for s in splits]
    fig, ax = plt.subplots(figsize=(6, 3.6))
    ax.bar(splits, fp, color=FP_C, label="FP (false alarm)")
    ax.bar(splits, tp, bottom=fp, color=TP_C, label="TP (real vulnerability)")
    for i, s in enumerate(splits):
        tot = tp[i] + fp[i]
        ax.text(i, tot, f"{tot}\n{tp[i] / tot:.1%} TP" if tot else "0", ha="center", va="bottom", fontsize=9)
    ax.set_ylabel("Semgrep alerts")
    ax.set_title("Alerts per split (project-based)")
    ax.legend(frameon=False, fontsize=9)
    ax.spines[["top", "right"]].set_visible(False)
    ax.set_ylim(0, max(np.add(tp, fp)) * 1.25)
    fig.tight_layout(); fig.savefig(out / "fig1_class_balance.png", dpi=200); plt.close(fig)


def baselines(results, out):
    names = ["B1", "B2", "B3"]
    def val(n, k):
        v = results[n][k]
        return (v["mean"], v["sd"]) if isinstance(v, dict) else (v, 0.0)
    x = np.arange(len(names)); w = 0.38
    fig, ax = plt.subplots(figsize=(6, 3.6))
    for off, k, c, lab in ((-w / 2, "recall", TP_C, "Recall (higher is better)"),
                           (w / 2, "fpr", "#D97B4F", "FPR (lower is better)")):
        m = [val(n, k)[0] for n in names]; e = [val(n, k)[1] for n in names]
        bars = ax.bar(x + off, m, w, yerr=e, capsize=3, color=c, label=lab)
        for b, v in zip(bars, m):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.02, f"{v:.2f}", ha="center", fontsize=8)
    ax.axhline(0.95, ls="--", lw=0.8, color=TP_C, label="recall target ≥ 0.95")
    ax.axhline(0.70, ls=":", lw=1, color="#D97B4F", label="FPR target ≤ 0.70 (30% below B1)")
    ax.set_xticks(x, ["B1 accept all", "B2 ignore tests", "B3 features"])
    ax.set_ylim(0, 1.35); ax.set_title("Test set: recall vs false positive rate (B3: mean ± SD, 5 seeds)", fontsize=10)
    ax.legend(frameon=False, fontsize=7.5, loc="upper center", ncol=2)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout(); fig.savefig(out / "fig2_baselines.png", dpi=200); plt.close(fig)


def pr_curve(pred, out):
    p, r, _ = precision_recall_curve(pred.label, pred.b3_score)
    base = pred.label.mean()
    fig, ax = plt.subplots(figsize=(5, 3.8))
    ax.plot(r, p, color=TP_C, label="B3 (median seed)")
    ax.axhline(base, ls="--", color="grey", lw=0.8, label=f"B1 / random = {base:.2f}")
    thr = pred.b3_threshold.iloc[0]
    sel = pred.b3_score >= thr
    if pred.label.sum():
        ax.scatter([(sel & (pred.label == 1)).sum() / pred.label.sum()],
                   [pred.label[sel].mean() if sel.any() else 0], color="#D97B4F", zorder=3,
                   label=f"chosen threshold {thr:.2f}")
    ax.set_xlabel("Recall"); ax.set_ylabel("Precision"); ax.set_xlim(0, 1.02); ax.set_ylim(0, 1.02)
    ax.set_title("Precision–recall curve on the test set", fontsize=10)
    ax.legend(frameon=False, fontsize=8); ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout(); fig.savefig(out / "fig3_pr_curve.png", dpi=200); plt.close(fig)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--results", default="src/ml/results")
    d = Path(ap.parse_args().results)
    class_balance(json.loads((d / "dataset_summary.json").read_text()), d)
    baselines(json.loads((d / "metrics.json").read_text())["results"], d)
    pr_curve(pd.read_csv(d / "test_predictions.csv"), d)
    print("saved:", *sorted(p.name for p in d.glob("fig*.png")))


if __name__ == "__main__":
    main()
