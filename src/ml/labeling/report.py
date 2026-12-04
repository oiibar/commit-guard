from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

import utils
from labels import LONG_LINE

STAGE = "[labeling/report]"
LABELS = ["TP", "FP", "AMBIGUOUS"]
COLORS = {"TP": "#2a78d6", "FP": "#eb6834", "AMBIGUOUS": "#1baf7a"}  # categorical slots 1-3, fixed order
INK, MUTED, GRID = "#0b0b0b", "#898781", "#e1e0d9"
FIG17, FIG18 = "17_label_distribution_by_language.png", "18_top20_rules_by_alerts.png"
PHASE = "02_labeling"
CEILING_SENTENCE = "All recall figures in this thesis are measured among alerts raised by Semgrep."


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def pct(x) -> str:
    return "n/a" if x is None else f"{x:.1%}"


def table(header: list[str], rows: list[list]) -> str:
    return "\n".join(["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
                     + ["| " + " | ".join(str(c) for c in r) + " |" for r in rows])


# ---------- figures ----------
def style(ax) -> None:
    ax.set_facecolor("#fcfcfb")
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.tick_params(colors=MUTED)
    ax.grid(axis="both", color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)


def figures(alerts: pd.DataFrame, cfg: dict) -> None:
    ct = alerts.groupby(["language", "label"]).size().unstack(fill_value=0).reindex(columns=LABELS, fill_value=0)
    ct = ct.loc[ct.sum(axis=1).sort_values(ascending=False).index]
    fig, ax = plt.subplots(figsize=(8, 4.5), facecolor="#fcfcfb")
    w = 0.27
    for i, lab in enumerate(LABELS):
        ax.bar([x + (i - 1) * w for x in range(len(ct))], ct[lab], w * 0.9, label=lab, color=COLORS[lab])
    ax.set_xticks(range(len(ct)), ct.index)
    ax.set_ylabel("alerts", color=INK)
    ax.set_title("Alert labels by language", loc="left", color=INK)
    style(ax)
    ax.grid(axis="x", visible=False)
    ax.legend(frameon=False)
    tot = ct.sum()
    top = ct.index[0]
    utils.save_figure(fig, FIG17, f"Of {int(tot.sum()):,} alerts, {tot['TP'] / tot.sum():.1%} are TP, "
                      f"{tot['FP'] / tot.sum():.1%} FP and {tot['AMBIGUOUS'] / tot.sum():.1%} AMBIGUOUS; "
                      f"{top} has the most alerts ({int(ct.loc[top].sum()):,}).", cfg, phase=PHASE)
    plt.close(fig)

    rc = alerts.groupby(["rule_id", "label"]).size().unstack(fill_value=0).reindex(columns=LABELS, fill_value=0)
    rc = rc.loc[rc.sum(axis=1).sort_values(ascending=False).index[:20]][::-1]
    short = [r.split(".")[-1][:45] + f" ({r.split('.')[0]})" for r in rc.index]
    fig, ax = plt.subplots(figsize=(9, 7), facecolor="#fcfcfb")
    left = pd.Series(0, index=rc.index)
    for lab in LABELS:
        ax.barh(short, rc[lab], left=left.values, label=lab, color=COLORS[lab], edgecolor="#fcfcfb", linewidth=2)
        left = left + rc[lab]
    ax.set_xlabel("alerts", color=INK)
    ax.set_title("Top 20 rules by alert count", loc="left", color=INK)
    style(ax)
    ax.grid(axis="y", visible=False)
    ax.legend(frameon=False, loc="lower right")
    best = rc.sum(axis=1).idxmax()
    share = rc.sum(axis=1).sum() / len(alerts)
    utils.save_figure(fig, FIG18, f"The top 20 rules produce {share:.1%} of all alerts; the largest, {best}, "
                      f"raises {int(rc.loc[best].sum()):,} ({rc.loc[best, 'TP'] / rc.loc[best].sum():.1%} TP).", cfg, phase=PHASE)
    plt.close(fig)


# ---------- report ----------
def write_report(stats, acc, manifest, cfg, sc, out: Path) -> None:
    pc = lambda d: pct(d["TP"] / sum(d.values()))
    lab, ld, o = stats["label"], stats["long_line_dropped"], stats["ceiling"]["overall"]
    n = sum(lab.values())
    scanned = acc["with_alerts"] + acc["scanned_no_alerts"]
    find = [f"Semgrep raised {acc['alerts']:,} alerts on {scanned:,} of {acc['total']:,} files; {n:,} are labeled and "
            f"{pc(lab)} of them are TP ({lab['TP']:,}).",
            f"{ld['alerts']:,} of {stats['n_alerts_raw']:,} raw alerts sit on lines over {LONG_LINE} characters "
            f"({ld['files']} minified files) and are dropped; {ld['label'].get('TP', 0):,} of them would have been TP.",
            f"{o['commits_with_tp']:,} of {o['commits_total']:,} commits ({pct(o['ceiling'])}) have a TP alert, "
            "so recall among Semgrep alerts cannot exceed this share of commits."]
    audit = ["Label audit pending: waiting for rater judgments in docs/label_audit.csv."]
    audit_table = ""
    if sc is not None:
        h, bl, kap = sc["rater"], sc["by_label"], sc["kappa_rater_llm"]
        lo, hi = h["ci95"]
        audit = [f"{h['wrong']} of {h['n']} audited labels are wrong ({pct(h['error_rate'])}, "
                 f"95% CI {pct(lo)}-{pct(hi)}); the error rate is {pct(bl['TP']['error_rate'])} for TP labels "
                 f"and {pct(bl['FP']['error_rate'])} for FP labels.",
                 f"Rater and LLM judgments agree with kappa {kap['kappa']:.2f} (n={kap['n']})."]
        audit_table = "\n" + table(["heuristic label", "judged", "wrong", "error rate"],
                                   [[k, v["n"], v["wrong"], pct(v["error_rate"])] for k, v in bl.items()]) + "\n"
    ceil = stats["ceiling"]["per_language"]
    rows = [["all", *(lab.get(k, 0) for k in LABELS), pc(lab), pct(o["ceiling"])]] + \
           [[k, *(v["label"].get(c, 0) for c in LABELS), pc(v["label"]), pct(ceil[k]["ceiling"])]
            for k, v in stats["per_language"].items()]
    md = f"""# Labeling report

Generated by `labeling/report.py`. Raw numbers: `data/interim/labeling_stats.json`, `scan_accounting.json`, `audit_scores.json`.

## Key findings

{chr(10).join(f"- {s}" for s in [*find, *audit])}

## Method

- Semgrep {manifest['version']} with {manifest['total_rules']} security rules (`semgrep-rules` @ `{manifest['sha'][:8]}`), timeout {cfg['semgrep']['timeout_s']} s, one retry of errored files. Setup notes: `semgrep_setup.md`.
- Each changed file is scanned alone on `code_before`.
- An alert on a line the fix deleted is TP. An alert near added-only lines is AMBIGUOUS. All other alerts are FP.
- AMBIGUOUS alerts are excluded from training and evaluation.

## Results

{table(['scope', *LABELS, 'TP share', 'commit ceiling'], rows)}
{audit_table}
![Label distribution by language](figures/{FIG17})

## Limits

- Labels are a heuristic, not human ground truth. AMBIGUOUS alerts are {pct(lab.get("AMBIGUOUS", 0) / n)} of all alerts.
- Semgrep sees one file at a time, so cross-file vulnerabilities are missed. {acc['errored']} files still errored after retry.
- {CEILING_SENTENCE}
"""
    out.write_text(md, encoding="utf-8", newline="\n")


def main(argv=None, interim: Path | None = None, docs: Path | None = None) -> None:
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    cfg = utils.load_config()
    interim = interim or utils.data_dir("interim", cfg)
    docs = docs or utils.docs_dir(PHASE)
    rd = lambda n: json.loads((interim / n).read_text(encoding="utf-8"))
    stats, acc, manifest = rd("labeling_stats.json"), rd("scan_accounting.json"), rd("semgrep_rules_manifest.json")
    sc = rd("audit_scores.json") if (interim / "audit_scores.json").exists() else None
    figures(pd.read_parquet(interim / "alerts_labeled.parquet"), cfg)
    out = docs / "labeling_report.md"
    write_report(stats, acc, manifest, cfg, sc, out)
    log(f"wrote {out}")


if __name__ == "__main__":
    main()
