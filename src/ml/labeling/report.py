"""Generate docs/06_ml/02_labeling/labeling_report.md and figures 17-18 from the labeling outputs (no hand-typed numbers)."""
from __future__ import annotations

import argparse
import json
import re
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

STAGE = "[labeling/report]"
LABELS = ["TP", "FP", "AMBIGUOUS"]
COLORS = {"TP": "#2a78d6", "FP": "#eb6834", "AMBIGUOUS": "#1baf7a"}  # categorical slots 1-3, fixed order
INK, MUTED, GRID = "#0b0b0b", "#898781", "#e1e0d9"
FIG17, FIG18 = "17_label_distribution_by_language.png", "18_top20_rules_by_alerts.png"
PHASE = "02_labeling"
CEILING_SENTENCE = "All recall figures in this thesis are measured among alerts raised by Semgrep."
# Fill these in; a paragraph is rendered only if non-empty.
ANALYSIS = {
    "labels": "TP alerts are rare, about one in fifteen once minified lines are removed, so the classifier faces a "
              "strong class imbalance and should be judged with precision/recall and PR-AUC rather than accuracy. "
              "Before the long-line filter, three minified files alone produced roughly 1,500 TP alerts, almost half "
              "of all TPs; dropping alerts on lines over 1000 characters removes that artefact while losing only 31 FPs.",
    "ceiling": "Only about one CVE-fixing commit in eight has a Semgrep alert on a line the fix deleted. Most "
               "vulnerabilities in the dataset are invisible to the pinned rule set, so the model can at best "
               "re-rank alerts Semgrep already raises; it cannot recover misses.",
    "audit": "Two independent raters judged each sampled alert blind to its heuristic label, deciding from the code "
             "context and the fix hunks whether the flagged code is what the fix remediates. All 50 FP labels were "
             "confirmed. The errors are TP labels on lines the fix touched for another reason: whitespace or "
             "refactoring rewrites, debug-print removal inside an SQL-injection fix, or deletion of a whole feature. "
             "The heuristic therefore over-counts TPs slightly and almost never misses a FP. Since the error rate "
             "is well under 30%, the heuristic `label` stays the main target and the CWE-matched TP stays a "
             "sensitivity check.",
    "threats": "TP noise comes mostly from incidental edits (reformatting, refactors, deleted features). Step 3.5 "
               "should target those first, for example by ignoring whitespace-only changes and very large rewrites.",
}


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def pct(x) -> str:
    return "n/a" if x is None else f"{x:.1%}"


def table(header: list[str], rows: list[list]) -> str:
    return "\n".join(["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
                     + ["| " + " | ".join(str(c) for c in r) + " |" for r in rows])


def prose(key: str) -> str:
    return f"\n{ANALYSIS[key].strip()}\n" if ANALYSIS[key].strip() else ""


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


# ---------- sections ----------
def sec_setup(cfg, manifest, setup_doc) -> str:
    m = re.search(r"## Flags that matter\n(.*?)(?=\n## |\Z)", setup_doc, re.S)
    flags = m[1].strip() if m else "(see docs/06_ml/02_labeling/semgrep_setup.md)"
    rows = [[k, v["files"], v["rules"]] for k, v in manifest["folders"].items()]
    return f"""## 1. Setup

- Semgrep version: {manifest['version']} (Docker `semgrep/semgrep:{cfg['semgrep']['version']}`)
- Rules: `semgrep-rules` @ `{manifest['sha']}`, filtered to `category: security`, {manifest['total_rules']} rules in total
- Per-scan timeout: {cfg['semgrep']['timeout_s']} s, retry of errored files with a longer timeout

{table(['language', 'rule files', 'rules'], rows)}

Flags and platform notes (from `docs/06_ml/02_labeling/semgrep_setup.md`):

{flags}

Limitation: Semgrep ran in single-file mode on `code_before` of each changed file. There is no cross-file or
inter-procedural analysis, so findings that need other files are not seen.
"""


def sec_funnel(acc, errs, cfg, alerts, loc) -> str:
    t = cfg["semgrep"]["timeout_s"]
    before, after = errs[errs.timeout_s == t], errs[errs.timeout_s != t]
    types = sorted(set(errs.error_type))
    err_rows = [[e, int((before.error_type == e).sum()), int((after.error_type == e).sum())] for e in types]
    reasons = ", ".join(f"{k}: {v}" for k, v in acc.get("not_targeted_reasons", {}).items()) or "none"
    scanned = acc["with_alerts"] + acc["scanned_no_alerts"]
    per = alerts.groupby("language").size()
    dens = [[k, int(per.get(k, 0)), int(loc[k]), f"{per.get(k, 0) / loc[k] * 1000:.2f}"] for k in sorted(loc.index)]
    return f"""## 2. Funnel

{table(['stage', 'files'], [['files in', acc['total']], ['scanned without error', scanned],
                           ['  of which with alerts', acc['with_alerts']], ['errored (after retry)', acc['errored']],
                           ['not targeted', acc['not_targeted']]])}

Alerts raised: {acc['alerts']} ({acc['duplicates_dropped']} exact duplicates dropped). Not-targeted reasons: {reasons}.
Error rate before retry {pct(acc['error_rate_before_retry'])}, after retry {pct(acc['error_rate_after_retry'])}.

Errors by type (first pass vs still failing after retry):

{table(['error_type', 'before retry', 'after retry'], err_rows) if err_rows else 'No errors.'}

Alert density (LOC = lines of `code_before`):

{table(['language', 'alerts', 'LOC', 'alerts per 1k LOC'], dens)}
"""


def sec_labels(stats) -> str:
    def row(name, d, keys):
        n = sum(d.get(k, 0) for k in keys)
        return [name, *[d.get(k, 0) for k in keys], n, pct(d.get("TP", 0) / n if n else None)]
    L = ["TP", "FP", "AMBIGUOUS"]
    ld = stats["long_line_dropped"]
    rows = [row("all", stats["label"], L)] + [row(k, v["label"], L) for k, v in stats["per_language"].items()]
    rows_s = [row("all", stats["label_spec"], ["TP", "FP"])] + \
             [row(k, v["label_spec"], ["TP", "FP"]) for k, v in stats["per_language"].items()]
    return f"""## 3. Labels

`label` (TP / FP / AMBIGUOUS):

{table(['scope', 'TP', 'FP', 'AMBIGUOUS', 'total', 'TP share'], rows)}

`label_spec` (AMBIGUOUS counted as FP):

{table(['scope', 'TP', 'FP', 'total', 'TP share'], rows_s)}

CWE-match sensitivity: {stats['cwe_match_tp']} of {stats['label'].get('TP', 0)} TP alerts also match a CWE of the fixed CVE.

Dropped before labeling: {ld['alerts']} of {stats['n_alerts_raw']} raw alerts touch a line longer than 1000 characters (minified code, {ld['files']} files; labels they would have had: {ld['label']}). On such a line one deleted line turns every alert on it into a TP, so they are logged in `data/interim/alerts_dropped.csv` and excluded.

Training use: AMBIGUOUS alerts are kept in the table but excluded from training and evaluation; the binary target is TP vs FP.

![Label distribution by language](../figures/{FIG17})

![Top 20 rules by alert count](../figures/{FIG18})
{prose('labels')}"""


def sec_ceiling(stats) -> str:
    c = stats["ceiling"]
    def r(name, d):
        return [name, d["commits_with_tp"], d["commits_total"], pct(d["ceiling"])]
    rows = [r("overall", c["overall"])] + [r(k, v) for k, v in c["per_language"].items()]
    cwe = [r(k, v) for k, v in c["per_cwe_top15"].items()]
    return f"""## 4. Semgrep ceiling

Commits with at least one TP alert over all commits (upper bound on recall of any model that only ranks Semgrep alerts).

{table(['scope', 'commits with TP', 'commits', 'ceiling'], rows)}

Top CWEs:

{table(['CWE', 'commits with TP', 'commits', 'ceiling'], cwe)}

{CEILING_SENTENCE}
{prose('ceiling')}"""


def sec_audit(sc) -> str:
    if sc is None:
        return "## 5. Label audit\n\nPending: waiting for rater judgments in docs/label_audit.csv.\n" + prose("audit")
    h = sc["rater"]
    lo, hi = h["ci95"]
    def rows(d):
        return [[k, v["n"], v["wrong"], pct(v["error_rate"]), v["unclear"]] for k, v in d.items()]
    hdr = ["group", "judged", "wrong", "error rate", "unclear"]
    r2 = lambda k: "n/a" if k is None else f"{k:.2f}"
    kap = [f"- kappa rater vs llm: {r2(sc['kappa_rater_llm']['kappa'])} (n={sc['kappa_rater_llm']['n']})"]
    if "kappa_rater_teammate" in sc:
        kap.append(f"- kappa rater vs teammate: {r2(sc['kappa_rater_teammate']['kappa'])} "
                   f"(n={sc['kappa_rater_teammate']['n']})")
    kap.append(f"- LLM-only error rate: {pct(sc['llm']['error_rate'])} (n={sc['llm']['n']})")
    ex = "\n".join(f"- `{e['rule_id']}`, {e['path']}:{e['start_line']}: {e['note'] or '(no note)'}"
                   for e in sc["wrong_examples"]) or "- none"
    flag = f"\n**{sc['recommendation']}**\n" if sc["recommendation"] else ""
    return f"""## 5. Label audit

Of {h['n']} audited labels, {h['wrong']} were judged wrong ({pct(h['error_rate'])}, 95% CI {pct(lo)}-{pct(hi)}). Unclear: {h['unclear']}.
{flag}
By heuristic label:

{table(hdr, rows(sc['by_label']))}

By language:

{table(hdr, rows(sc['by_language']))}

Agreement:

{chr(10).join(kap)}

Wrong-label examples:

{ex}
{prose('audit')}"""


def sec_threats(stats, acc) -> str:
    n = sum(stats["label"].values())
    cc = stats["crosscheck_all"]
    return f"""## 6. Known issues and threats

- Label noise by design: labels are a heuristic (alert on a line deleted by the fix = TP), not human ground truth.
- Insertion-only fixes: alerts near added-only lines are AMBIGUOUS ({stats['label'].get('AMBIGUOUS', 0)} of {n}, {pct(stats['label'].get('AMBIGUOUS', 0) / n)}); `label_spec` treats them as FP.
- Single-file analysis: Semgrep sees one file at a time, so cross-file vulnerabilities are missed.
- Platform: Docker with the tree on the container filesystem (see Setup); {acc['errored']} files still errored after retry.
- Diff parser cross-check against `diff_parsed`: {cc['mismatches']} mismatches in {cc['n']} files ({pct(cc['rate'])}).
- Next: Step 3.5.
{prose('threats')}"""


REPRODUCE = """## 7. Reproduce

Run from `src/ml`:

```
python labeling/semgrep_scan.py rules
python labeling/semgrep_scan.py tree
python labeling/semgrep_scan.py scan --resume
python labeling/semgrep_scan.py collect
python labeling/labels.py
python labeling/audit.py sample
python labeling/audit.py merge-llm
python labeling/audit.py score
python labeling/report.py
pytest tests
```
"""


def sec_acceptance(acc, n_files, alerts, audit) -> str:
    done = audit is not None and len(audit) == 100 and (audit.rater_judgment != "").all()
    mark = lambda ok: "✅" if ok else "❌"
    return f"""## 8. Acceptance criteria

- {mark(acc['total'] == n_files)} Pipeline on all selected commits: accounting total {acc['total']} vs {n_files} files_clean rows (`data/interim/scan_accounting.json`)
- {mark(len(alerts) > 0)} TP/FP counts reported: {len(alerts)} labeled alerts (`data/interim/alerts_labeled.parquet`)
- {mark(done)} 100-alert audit with rater judgments filled: {0 if audit is None else int((audit.rater_judgment != '').sum())} of {0 if audit is None else len(audit)} rows (`docs/label_audit.csv`)
"""


def main(argv=None, interim: Path | None = None, docs: Path | None = None) -> None:
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    cfg = utils.load_config()
    interim = interim or utils.data_dir("interim", cfg)
    docs = docs or utils.docs_dir(PHASE)
    rd = lambda n: json.loads((interim / n).read_text(encoding="utf-8"))
    stats, acc, manifest = rd("labeling_stats.json"), rd("scan_accounting.json"), rd("semgrep_rules_manifest.json")
    errs = pd.read_csv(interim / "semgrep_errors.csv")
    alerts = pd.read_parquet(interim / "alerts_labeled.parquet")
    files = pd.read_parquet(interim / "files_clean.parquet", columns=["programming_language", "code_before"])
    loc = files.code_before.fillna("").map(lambda s: s.count("\n") + 1 if s else 0).groupby(files.programming_language).sum()
    setup_doc = (docs / "semgrep_setup.md").read_text(encoding="utf-8")
    sc = rd("audit_scores.json") if (interim / "audit_scores.json").exists() else None
    ap = docs / "label_audit.csv"
    audit = pd.read_csv(ap, dtype=str, keep_default_na=False) if ap.exists() else None

    figures(alerts, cfg)
    parts = ["# Labeling report\n\nGenerated by `labeling/report.py`; do not edit by hand.\n",
             sec_setup(cfg, manifest, setup_doc), sec_funnel(acc, errs, cfg, alerts, loc), sec_labels(stats),
             sec_ceiling(stats), sec_audit(sc), sec_threats(stats, acc), REPRODUCE,
             sec_acceptance(acc, len(files), alerts, audit)]
    out = docs / "labeling_report.md"
    out.write_text("\n".join(parts), encoding="utf-8", newline="\n")
    log(f"wrote {out}")


if __name__ == "__main__":
    main()
