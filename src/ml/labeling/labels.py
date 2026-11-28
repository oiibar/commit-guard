from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path

import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

import utils

STAGE = "[labeling/labels]"
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
OUT_COLS = ["alert_id", "file_change_id", "hash", "repo_url", "language", "rule_id", "path",
            "start_line", "end_line", "severity", "message", "cwe_rule", "cwe_cve", "cwe_match",
            "label", "label_spec"]
LONG_LINE = 1000


def log(msg: str) -> None:
    print(f"{STAGE} {msg}", flush=True)


def changed_old_lines(diff: str) -> tuple[set[int], set[int]]:
    """(deleted, insert_points) in old-file numbering; an insert point is the old line a '+' goes before."""
    deleted: set[int] = set()
    inserts: set[int] = set()
    old = old_rem = new_rem = 0
    # split on newline only: splitlines() also breaks on form feed and U+2028 inside code lines
    for line in diff.split("\n"):
        if line.startswith("\\"):
            continue
        if old_rem > 0 or new_rem > 0:
            c = line[:1]
            if c == "-":
                deleted.add(old); old += 1; old_rem -= 1
            elif c == "+":
                inserts.add(old); new_rem -= 1
            else:  # context; "" is a blank context line whose leading space was stripped
                old += 1; old_rem -= 1; new_rem -= 1
            continue
        m = HUNK.match(line)
        if m:
            old_rem = 1 if m[2] is None else int(m[2])
            new_rem = 1 if m[4] is None else int(m[4])
            old = int(m[1]) + (1 if old_rem == 0 else 0)  # ",0" start names the line before the insertion
    return deleted, inserts


def label(alert_range: tuple[int, int], deleted: set[int], insert_points: set[int], margin: int = 3) -> str:
    s, e = alert_range
    if any(s <= d <= e for d in deleted):
        return "TP"
    if any(s - margin <= p <= e + margin for p in insert_points):
        return "AMBIGUOUS"
    return "FP"


def crosscheck(df: pd.DataFrame, n: int = 200, seed: int = 0) -> dict:
    sub = df.sample(n=min(n, len(df)), random_state=seed)
    bad = [int(r.file_change_id) for r in sub.itertuples()
           if changed_old_lines(r.diff)[0] != {ln for ln, _ in ast.literal_eval(r.diff_parsed)["deleted"]}]
    return {"n": len(sub), "mismatches": len(bad), "rate": len(bad) / len(sub), "examples": bad[:5]}


def _cwes(s) -> set[str]:
    return set(re.findall(r"CWE-\d+", s)) if isinstance(s, str) else set()


def _ceiling(files: pd.DataFrame, tp: pd.DataFrame) -> dict:
    """tp: TP alerts with columns hash, language. Per-language counts only TPs in that language's files."""
    d = lambda g, hashes: {"commits_with_tp": len(set(g["hash"]) & hashes),
                           "commits_total": int(g["hash"].nunique())}
    all_tp = set(tp["hash"])
    out = {"overall": d(files, all_tp)}
    out["per_language"] = {k: d(g, set(tp.loc[tp.language == k, "hash"]))
                           for k, g in files.groupby("programming_language")}
    pairs = files[["hash", "cwe_ids"]].assign(cwe=files["cwe_ids"].map(_cwes)).explode("cwe").dropna(subset=["cwe"])
    pairs = pairs.drop_duplicates(["hash", "cwe"])
    top = pairs.groupby("cwe")["hash"].nunique().nlargest(15).index
    out["per_cwe_top15"] = {c: d(pairs[pairs.cwe == c], all_tp) for c in top}
    for v in list(out["per_language"].values()) + list(out["per_cwe_top15"].values()) + [out["overall"]]:
        v["ceiling"] = v["commits_with_tp"] / v["commits_total"]
    return out


def main(argv=None, interim: Path | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--limit", type=int, default=None, help="only label the first N alerts")
    args = ap.parse_args(argv)
    cfg = utils.load_config()
    interim = interim or utils.data_dir("interim", cfg)

    files = pd.read_parquet(interim / "files_clean.parquet",
                            columns=["file_change_id", "hash", "repo_url", "programming_language",
                                     "diff", "diff_parsed", "cwe_ids", "code_before"])
    alerts = pd.read_parquet(interim / "alerts_raw.parquet")
    if args.limit:
        alerts = alerts.head(args.limit)
    assert alerts.file_change_id.isin(files.file_change_id).all(), "alert with unknown file_change_id"
    n_in = len(alerts)

    wanted = set(alerts.file_change_id)
    changed = {r.file_change_id: changed_old_lines(r.diff) for r in files.itertuples()
               if r.file_change_id in wanted}
    lines = {r.file_change_id: r.code_before.split("\n") for r in files.itertuples() if r.file_change_id in wanted}
    files = files.drop(columns=["code_before"])
    df = alerts.merge(files.drop(columns=["diff", "diff_parsed"]), on="file_change_id", how="left")
    assert len(df) == n_in, "join changed row count"
    df["label"] = [label((s, e), *changed[f]) for s, e, f in zip(df.start_line, df.end_line, df.file_change_id)]
    df["language"] = df.programming_language
    df["cwe_cve"] = df.cwe_ids.fillna("")
    df["cwe_match"] = [lb == "TP" and bool(_cwes(a) & _cwes(b)) for lb, a, b in zip(df.label, df.cwe_rule, df.cwe_cve)]
    df["label_spec"] = df.label.where(df.label == "TP", "FP")

    # minified bundles: one deleted line makes every alert on it TP, so drop alerts touching a >1000-char line
    long = pd.Series([any(len(x) > LONG_LINE for x in lines[f][s - 1:e])
                      for f, s, e in zip(df.file_change_id, df.start_line, df.end_line)], index=df.index)
    lt = df[long]
    lt.assign(reason=f"long_line>{LONG_LINE}")[["alert_id", "file_change_id", "rule_id", "label", "reason"]].to_csv(
        interim / "alerts_dropped.csv", index=False)
    df = df[~long]
    assert len(df) + len(lt) == n_in, "kept + dropped != raw alerts"
    df[OUT_COLS].to_parquet(interim / "alerts_labeled.parquet", index=False)

    top_rules = df.rule_id.value_counts().head(20).index
    stats = {
        "n_alerts_raw": n_in,
        "n_alerts": len(df),
        "label": df.label.value_counts().to_dict(),
        "label_spec": df.label_spec.value_counts().to_dict(),
        "per_language": {k: {"label": g.label.value_counts().to_dict(),
                             "label_spec": g.label_spec.value_counts().to_dict()}
                         for k, g in df.groupby("language")},
        "top_rules": {r: df[df.rule_id == r].label.value_counts().to_dict() for r in top_rules},
        "cwe_match_tp": int(df.cwe_match.sum()),
        "long_line_dropped": {"alerts": len(lt), "files": int(lt.file_change_id.nunique()),
                              "label": lt.label.value_counts().to_dict(),
                              "per_language": lt.language.value_counts().to_dict()},
        "ceiling": _ceiling(files, df.loc[df.label == "TP", ["hash", "language"]]),
        "crosscheck_sample": crosscheck(files, 200, cfg["seeds"][0]),
        "crosscheck_all": crosscheck(files, len(files), cfg["seeds"][0]),
    }
    (interim / "labeling_stats.json").write_text(json.dumps(stats, indent=2, default=int), encoding="utf-8")
    log(f"{n_in} alerts: {stats['label']}; crosscheck all: {stats['crosscheck_all']}")


if __name__ == "__main__":
    main()
