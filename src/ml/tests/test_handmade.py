from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "features"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import handmade

DIFF = "@@ -1,4 +1,4 @@\n a\n-b\n+B\n c\n d\n@@ -40,2 +40,2 @@\n x\n-y\n+Y"


def toy(n: int = 12) -> pd.DataFrame:
    rng = np.random.default_rng(0)
    return pd.DataFrame({
        "alert_id": range(n),
        "split": ["train"] * (n - 4) + ["val"] * 2 + ["test"] * 2,
        "y": rng.integers(0, 2, n),
        "group_id": np.arange(n) % 6,
        "rule_id": ["r1", "r2", "r3"] * (n // 3),
        "language": ["Python"] * n,
        "severity": ["ERROR", "WARNING"] * (n // 2),
        "cwe_rule": ["CWE-79"] * n,
        "path": ["app/x.py", "tests/test_x.py"] * (n // 2),
        "start_line": [2, 20] * (n // 2),
        "end_line": [2, 21] * (n // 2),
        "found": [True] * n,
        "start": [1] * n,
        "end": [30] * n,
        "alert_snippet": ["eval(query)"] * n,
        "diff": [DIFF] * n,
        "msg": ["Fix XSS, CVE-2020-1234"] * n,
        "files_in_commit": [3] * n,
        "diff_added": [2] * n,
        "diff_deleted": [2] * n,
        "code_lines": [50] * n,
        "alerts_in_file": [2] * n,
        "same_rule_in_file": [1] * n,
    })


def test_setting_m_drops_fix_line_features():
    df = toy()
    a = handmade.features(df, df.split == "train", "A")
    m = handmade.features(df, df.split == "train", "M")
    assert set(handmade.ONLY_A) <= set(a.columns)
    assert not set(handmade.ONLY_A) & set(m.columns)


def test_overlap_and_distance_follow_deleted_lines():
    df = toy()
    a = handmade.features(df, df.split == "train", "A")
    assert a.overlaps_change.tolist()[:2] == [1, 0]
    assert a.dist_to_change.tolist()[:2] == [0, 19 - 2]


def test_diff_size_features_do_not_depend_on_alert_position():
    df = toy()
    for setting in ("A", "M"):
        x = handmade.features(df, df.split == "train", setting)
        assert x[["n_hunks", "lines_added", "lines_deleted"]].iloc[:2].nunique().eq(1).all()
        assert x.n_hunks.iloc[0] == 2


def test_rule_rate_is_out_of_fold_on_train_and_full_train_elsewhere():
    df = toy(24)
    tr = df.split == "train"
    x = handmade.features(df, tr, "M")
    k = handmade.B3["te_smoothing"]
    prior = df.y[tr].mean()
    g = df[tr].groupby("rule_id").y.agg(["sum", "count"])
    full = ((g["sum"] + k * prior) / (g["count"] + k))
    assert np.allclose(x.rule_rate[~tr], df.rule_id[~tr].map(full))
    assert not np.allclose(x.rule_rate[tr], df.rule_id[tr].map(full))


def test_no_missing_numeric_values():
    df = toy()
    x = handmade.features(df, df.split == "train", "A")
    assert not x.select_dtypes("number").isna().any().any()


@pytest.mark.parametrize("col", ["label", "y", "label_spec", "cwe_cve", "cwe_match"])
def test_guard_rejects_label_columns(col):
    df = toy()
    x = handmade.features(df, df.split == "train", "M").assign(**{col: 1})
    with pytest.raises(ValueError):
        handmade.check(x, "M")


def test_guard_rejects_fix_line_features_in_m():
    df = toy()
    x = handmade.features(df, df.split == "train", "A")
    with pytest.raises(ValueError):
        handmade.check(x, "M")
