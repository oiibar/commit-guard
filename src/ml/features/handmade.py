from __future__ import annotations

import re
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupKFold

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "features", ML_ROOT / "labeling", ML_ROOT / "baselines"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import utils
from inputs import HUNK, mask_message
from labels import changed_old_lines

CFG = utils.load_config()
B3 = CFG["b3"]
TEST_PAT = re.compile(CFG["baselines"]["test_pat"], re.I)
CATS = ["language", "severity", "ext", "cwe"]
ONLY_A = ["overlaps_change", "dist_to_change"]
FORBIDDEN = {"label", "y", "label_spec", "cwe_cve", "cwe_match"}


def load(interim: Path, processed: Path, splits: tuple[str, ...]) -> pd.DataFrame:
    from rules import load as load_rows

    df = load_rows(interim, processed)
    df = df[df.split.isin(splits)].drop(columns=["language"])
    alerts = pd.read_parquet(interim / "alerts_labeled.parquet",
                             columns=["alert_id", "file_change_id", "rule_id", "language", "severity", "cwe_rule",
                                      "start_line", "end_line"])
    alerts["alerts_in_file"] = alerts.groupby("file_change_id").alert_id.transform("size")
    alerts["same_rule_in_file"] = alerts.groupby(["file_change_id", "rule_id"]).alert_id.transform("size")
    df = df.merge(alerts, on="alert_id", validate="one_to_one")
    df = df.merge(pd.read_parquet(processed / "split_v1.parquet", columns=["alert_id", "group_id"]),
                  on="alert_id", validate="one_to_one")
    df = df.merge(pd.read_parquet(interim / "context_v1.parquet",
                                  columns=["alert_id", "found", "start", "end", "alert_snippet"]),
                  on="alert_id", validate="one_to_one")
    files = pd.read_parquet(interim / "files_clean.parquet",
                            columns=["file_change_id", "diff", "msg", "files_in_commit", "diff_added", "diff_deleted",
                                     "code_lines"],
                            filters=[("file_change_id", "in", list(set(df.file_change_id)))])
    n = len(df)
    df = df.merge(files, on="file_change_id", validate="many_to_one")
    assert len(df) == n, "join changed row count"
    return df.reset_index(drop=True)


def rule_rate(rules_fit: pd.Series, y_fit: pd.Series, rules_apply: pd.Series, k: float) -> np.ndarray:
    prior = y_fit.mean()
    g = y_fit.groupby(rules_fit.values).agg(["sum", "count"])
    return rules_apply.map((g["sum"] + k * prior) / (g["count"] + k)).fillna(prior).to_numpy()


def target_encode(df: pd.DataFrame, train_mask: pd.Series) -> np.ndarray:
    k = B3["te_smoothing"]
    tr = df[train_mask]
    out = np.empty(len(df))
    out[~train_mask.to_numpy()] = rule_rate(tr.rule_id, tr.y, df.rule_id[~train_mask], k)
    pos = np.flatnonzero(train_mask.to_numpy())
    for fit, enc in GroupKFold(B3["cv_folds"]).split(tr, groups=tr.group_id):
        out[pos[enc]] = rule_rate(tr.rule_id.iloc[fit], tr.y.iloc[fit], tr.rule_id.iloc[enc], k)
    return out


def fix_lines(diff: str, s: int, e: int) -> dict:
    deleted, inserts = changed_old_lines(diff)
    return {"overlaps_change": int(any(s <= d <= e for d in deleted)),
            "dist_to_change": min((max(0, c - e, s - c) for c in deleted | inserts), default=10 ** 6)}


def features(df: pd.DataFrame, train_mask: pd.Series, setting: str, rr: np.ndarray | None = None,
             cats: dict | None = None) -> pd.DataFrame:
    """rr and cats let a serving path pass the train-fitted rule rates and category lists instead of train rows."""
    snippet = df.alert_snippet.fillna("").str.lower()
    msg = df.msg.fillna("") if setting == "A" else df.msg.fillna("").map(mask_message)
    x = pd.DataFrame({
        "rule_rate": target_encode(df, train_mask) if rr is None else rr,
        "language": df.language,
        "severity": df.severity,
        "cwe": df.cwe_rule.fillna("").str.extract(r"(CWE-\d+)", expand=False).fillna("none"),
        "span": df.end_line - df.start_line + 1,
        "is_test": df.path.map(lambda p: int(bool(TEST_PAT.search(p)))),
        "path_depth": df.path.str.count("/"),
        "ext": df.path.str.extract(r"(\.[A-Za-z0-9]+)$", expand=False).fillna("none").str.lower(),
        "code_lines": df.code_lines,
        "alerts_in_file": df.alerts_in_file,
        "same_rule_in_file": df.same_rule_in_file,
        "rel_pos": df.start_line / df.code_lines.clip(lower=1),
        "in_function": df.found.astype(int),
        "func_len": np.where(df.found, df.end - df.start + 1, 0),
        **{f"code_{w}": snippet.str.count(w) for w in B3["code_words"]},
        "files_in_commit": df.files_in_commit,
        "n_hunks": df["diff"].fillna("").map(lambda t: sum(bool(HUNK.match(ln)) for ln in t.split("\n"))),
        "lines_added": df.diff_added,
        "lines_deleted": df.diff_deleted,
        "msg_len": msg.str.len(),
        **{f"msg_{w}": msg.str.lower().str.count(w) for w in B3["msg_words"]},
    }, index=df.index)
    if setting == "A":
        d = [fix_lines(t, s, e) for t, s, e in zip(df["diff"].fillna(""), df.start_line, df.end_line)]
        x = pd.concat([x, pd.DataFrame(d, index=df.index)], axis=1)
    for c in CATS:
        x[c] = pd.Categorical(x[c], categories=cats[c] if cats else sorted(x.loc[train_mask, c].unique()))
    check(x, setting)
    return x


def check(x: pd.DataFrame, setting: str) -> None:
    bad = FORBIDDEN | (set(ONLY_A) if setting == "M" else set())
    if bad & set(x.columns):
        raise ValueError(f"forbidden feature columns for setting {setting}: {sorted(bad & set(x.columns))}")
