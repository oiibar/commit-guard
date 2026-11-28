"""Phase 6, Step 6.2: baselines B1 (keep every alert) and B2 (hide alerts in test files), scored on val and test,
with results/baselines_b1_b2.json, docs/06_ml/04_baselines/baseline_report.md and figure 20."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import statistics
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "labeling"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import matplotlib.pyplot as plt
import utils
from eval.metrics import evaluate, success_check
from labels import changed_old_lines
from report import COLORS, INK, MUTED, pct, style, table

STAGE = "[baselines/rules]"
PHASE = "04_baselines"
SPLITS = ["val", "test"]
METRICS = ["recall", "precision", "f1", "fpr", "mcc", "pr_auc"]
FIG20 = "20_pr_baselines.png"
LOOK = {"B1": (COLORS["TP"], "o"), "B2": (COLORS["FP"], "s")}
PR_AUC_RULE = ("PR-AUC for B1 and B2 is `average_precision_score` with the 0/1 keep decision as the score; "
               "B1's score is constant, so its PR-AUC equals the split's TP share.")
RECALL_TARGET, FPR_TARGET = 0.95, 0.70
TEST_PAT = re.compile(utils.load_config()["baselines"]["test_pat"], re.I)


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def b1(df: pd.DataFrame) -> np.ndarray:
    return np.ones(len(df), dtype=int)


def b2(df: pd.DataFrame) -> np.ndarray:
    return (~df.path.map(lambda p: bool(TEST_PAT.search(p)))).astype(int).values


def b4(df: pd.DataFrame) -> np.ndarray:
    return np.array([int(any(s <= d <= e for d in changed_old_lines(t)[0]))
                     for t, s, e in zip(df["diff"].fillna(""), df.start_line, df.end_line)], dtype=int)


SYSTEMS = {"B1": b1, "B2": b2}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def ids_hash(ids) -> str:
    return hashlib.sha256(",".join(str(i) for i in sorted(ids)).encode()).hexdigest()


def load(interim: Path, processed: Path) -> pd.DataFrame:
    rows = pd.read_parquet(processed / "inputs_V0.parquet", columns=["alert_id", "split", "label"])
    meta = pd.read_parquet(interim / "alerts_labeled.parquet", columns=["alert_id", "path", "language"])
    df = rows.merge(meta, on="alert_id", how="left", validate="one_to_one")
    assert len(df) == len(rows) and df.path.notna().all(), "input row without alert metadata"
    return df.assign(y=(df.label == "TP").astype(int))


def score(df: pd.DataFrame, seeds: list[int]) -> list[dict]:
    runs = []
    for seed in seeds:
        utils.set_seed(seed)
        runs.append({name: {s: evaluate(d.y, pred, pred) for s, d in df.groupby("split") if s in SPLITS
                            for pred in [fn(d)]} for name, fn in SYSTEMS.items()})
    return runs


def summarise(runs: list[dict]) -> dict:
    out = {}
    for name in SYSTEMS:
        out[name] = {}
        for s in SPLITS:
            m = dict(runs[0][name][s])
            m["sd"] = {k: statistics.stdev(r[name][s][k] for r in runs) for k in METRICS}
            m["success_check"] = success_check(runs[0][name][s], runs[0]["B1"][s])
            out[name][s] = m
    return out


def hidden(d: pd.DataFrame) -> dict:
    h = d[b2(d) == 0]
    return {"alerts": len(d), "hidden": len(h), "hidden_tp": int(h.y.sum()),
            "hidden_tp_share": float(h.y.mean()) if len(h) else None, "tp_share": float(d.y.mean())}


def figure(out: dict, cfg: dict) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(9, 4), sharey=True, facecolor="#fcfcfb")
    for ax, s in zip(axes, SPLITS):
        b1m, b2m = out["systems"]["B1"][s], out["systems"]["B2"][s]
        ax.scatter(b1m["recall"], b1m["precision"], s=220, facecolors="none", edgecolors=LOOK["B1"][0],
                   linewidths=2, marker=LOOK["B1"][1], label="B1", zorder=3)
        ax.scatter(b2m["recall"], b2m["precision"], s=50, color=LOOK["B2"][0], marker=LOOK["B2"][1], label="B2",
                   zorder=4)
        ax.axvline(RECALL_TARGET, color=MUTED, linewidth=1, linestyle="--")
        ax.text(RECALL_TARGET, 0.19, f" recall target {RECALL_TARGET}", color=MUTED, fontsize=8, va="top")
        ax.set_xlim(0.9, 1.01)
        ax.set_ylim(0, 0.2)
        ax.set_xlabel("recall", color=INK)
        ax.set_title(f"{s} (TP share {pct(out['b2_hidden'][s]['tp_share'])})", loc="left", color=INK, fontsize=10)
        style(ax)
    axes[0].set_ylabel("precision", color=INK)
    axes[0].legend(frameon=False, loc="lower left")
    fig.suptitle("B1 and B2 operating points", x=0.06, ha="left", color=INK)
    t1, t2 = out["systems"]["B1"]["test"], out["systems"]["B2"]["test"]
    utils.save_figure(fig, FIG20, f"On test, B1 sits at recall {t1['recall']:.3f} / precision {t1['precision']:.3f} "
                      f"and B2 at {t2['recall']:.3f} / {t2['precision']:.3f}: the test-file rule barely moves the "
                      "operating point.", cfg, phase=PHASE)
    plt.close(fig)


def metric_rows(out: dict, s: str) -> list[list]:
    return [[name, *(f"{m[k]:,}" for k in ("tp", "fp", "tn", "fn")), *(f"{m[k]:.3f} ± {m['sd'][k]:.3f}" for k in METRICS)]
            for name, v in out["systems"].items() for m in [v[s]]]


def results_table(out: dict, s: str) -> str:
    head = ["system", "TP", "FP", "TN", "FN", "Recall", "Precision", "F1", "FPR", "MCC", "PR-AUC"]
    return table(head, metric_rows(out, s))


def hidden_rows(d: dict) -> list[list]:
    return [[k, f"{v['alerts']:,}", f"{v['hidden']:,}", pct(v["hidden"] / v["alerts"]), v["hidden_tp"],
             pct(v["hidden_tp_share"]), pct(v["tp_share"])] for k, v in d.items()]


def write_report(out: dict, path: Path) -> None:
    sem, h, sd = out["semgrep"], out["b2_hidden"], out["sha256"]
    b1, b2 = out["systems"]["B1"]["test"], out["systems"]["B2"]["test"]
    chk = b2["success_check"]
    hv = h["val"]
    setup = table(["split", "rows scored", "TP", "FP", "TP share"],
                  [[s, f"{h[s]['alerts']:,}", f"{out['systems']['B1'][s]['tp']:,}", f"{out['systems']['B1'][s]['fp']:,}",
                    pct(h[s]["tp_share"])] for s in SPLITS])
    hidden_head = ["", "alerts", "hidden by B2", "hidden share", "hidden TP", "TP share among hidden", "TP share"]
    recall_line = (f"B2 recall on test is {b2['recall']:.3f}, at or above the {RECALL_TARGET} target."
                   if b2["recall"] >= RECALL_TARGET else
                   f"B2 recall on test is {b2['recall']:.3f}, below the {RECALL_TARGET} target, so B2 already fails it.")
    md = f"""# Baseline report: B1 and B2

Generated by `baselines/rules.py`; do not edit by hand. Raw numbers: `results/baselines_b1_b2.json`.

## 1. Setup

{setup}

- Semgrep {sem['version']}, rules commit `{sem['rules_commit']}`. Both systems read the same single Semgrep run.
- Rows, splits and labels come from `inputs_V0.parquet` (sha256 `{sd['inputs_V0.parquet']}`); paths from
  `alerts_labeled.parquet` (sha256 `{sd['alerts_labeled.parquet']}`, matches `labels_v1_manifest.json`).
- Sorted test `alert_id` hash `{sd['test_alert_ids']}`; val `{sd['val_alert_ids']}`. B1 and B2 are scored on these exact rows.
- Seeds {', '.join(map(str, out['seeds']))}. B1 and B2 learn nothing and use no randomness, so all {len(out['seeds'])} runs are identical and SD is 0.
- B2 hides an alert when its path matches this pattern (case-insensitive), fixed in advance from the roadmap and not tuned:
  `{out['test_pat']}`

## 2. Results

Test (headline):

{results_table(out, 'test')}

Validation:

{results_table(out, 'val')}

Values are mean ± SD over the seeds. {PR_AUC_RULE}

## 3. What B2 hides

{table(hidden_head, hidden_rows(h))}

Train is listed for context only; nothing is fitted on it. {recall_line}

Test, by language:

{table(['language', *hidden_head[1:]], hidden_rows(out['b2_hidden_by_language_test']))}

Five test paths B2 hides:

{chr(10).join(f"- `{p}`" for p in out['b2_hidden_examples_test'])}

## 4. Against the targets

Success rule (`success_check`, B2 against B1 on test): FPR reduction {pct(chk['fpr_reduction'])} (target at least 30%),
recall drop {chk['recall_drop_pp']:.1f} points (target at most 5). Result: **{'pass' if chk['passed'] else 'fail'}**.

## 5. Analysis

On test, B2 hides {h['test']['hidden']} of {h['test']['alerts']:,} alerts, {pct(h['test']['hidden'] / h['test']['alerts'])} of the
total. It loses {h['test']['hidden_tp']} TP, so recall stays at {b2['recall']:.3f}, but FPR only falls from
{b1['fpr']:.3f} to {b2['fpr']:.3f}. Validation tells the same story: {hv['hidden']} alerts hidden, {hv['hidden_tp']} of them TP.
Test files are rare in val and test ({pct(h['val']['hidden'] / h['val']['alerts'])} and {pct(h['test']['hidden'] / h['test']['alerts'])} of alerts)
and much more common in train ({pct(h['train']['hidden'] / h['train']['alerts'])}). The split keeps each repository in
one split, and the repositories with many test-file alerts landed in train. A path rule cannot do much on val and test.

The targets for B3 and CodeBERT are FPR at most {FPR_TARGET:.2f} with recall at least {RECALL_TARGET}. B2 leaves
{b2['fpr'] - FPR_TARGET:.3f} of FPR still to remove, so a model has to recognise noise inside production code,
not just skip test folders. B1's precision of {b1['precision']:.3f} is the floor any useful filter has to beat.

![B1 and B2 operating points](figures/{FIG20})

## 6. Not done here

- B3 (hand-made features + XGBoost): Step 6.3.
- B4 ("overlaps a changed line"): uses fix-commit information; built together with B3.
- Threshold rule: Step 7.5; B1 and B2 have no score to threshold.
- Latency: measured with the serving path in a later phase.
"""
    path.write_text(md, encoding="utf-8", newline="\n")


def main(argv=None, interim: Path | None = None, processed: Path | None = None, docs: Path | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.parse_args(argv)
    cfg = utils.load_config()
    interim = interim or utils.data_dir("interim", cfg)
    processed = processed or utils.data_dir("processed", cfg)
    docs = docs or utils.docs_dir(PHASE)
    results = utils.ml_path(cfg["paths"]["results"])
    results.mkdir(parents=True, exist_ok=True)

    manifest = json.loads((utils.docs_dir("02_labeling") / "labels_v1_manifest.json").read_text(encoding="utf-8"))
    labeled_sha = sha256(interim / "alerts_labeled.parquet")
    if labeled_sha != manifest["sha256"]["data/interim/alerts_labeled.parquet"]:
        raise SystemExit("alerts_labeled.parquet does not match labels_v1_manifest.json")

    df = load(interim, processed)
    seeds = cfg["seeds"]
    runs = score(df, seeds)
    assert all(r == runs[0] for r in runs), "baselines differ across seeds"
    for s in SPLITS:
        m = runs[0]["B1"][s]
        assert (m["recall"], m["fpr"], m["mcc"]) == (1.0, 1.0, 0.0), f"B1 sanity failed on {s}"
    log(f"{len(seeds)} seeded runs identical; B1 sanity holds on {', '.join(SPLITS)}")

    test = df[df.split == "test"]
    by_lang = {lang: hidden(d) for lang, d in test.groupby("language")}
    paths = test[b2(test) == 0].path.drop_duplicates()
    examples = sorted(paths.sample(min(5, len(paths)), random_state=cfg["baselines"]["sample_seed"]))
    out = {
        "seeds": seeds,
        "semgrep": {"version": cfg["semgrep"]["version"], "rules_commit": cfg["semgrep"]["rules_commit"]},
        "test_pat": cfg["baselines"]["test_pat"],
        "sha256": {"inputs_V0.parquet": sha256(processed / "inputs_V0.parquet"),
                   "alerts_labeled.parquet": labeled_sha,
                   **{f"{s}_alert_ids": ids_hash(df.alert_id[df.split == s]) for s in SPLITS}},
        "systems": summarise(runs),
        "b2_hidden": {s: hidden(df[df.split == s]) for s in ["train", *SPLITS]},
        "b2_hidden_by_language_test": by_lang,
        "b2_hidden_examples_test": examples,
    }
    path = results / cfg["baselines"]["results_file"]
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8", newline="\n")
    figure(out, cfg)
    write_report(out, docs / "baseline_report.md")
    log(f"wrote {path} and {docs / 'baseline_report.md'}")


if __name__ == "__main__":
    main()
