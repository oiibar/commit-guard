from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "models"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import xgb
from eval.metrics import pick_threshold

SPACE = {"max_depth": [3, 8], "learning_rate": [0.03, 0.1], "min_child_weight": [1, 5],
         "subsample": [0.6, 1.0], "colsample_bytree": [0.6, 1.0]}


def test_pick_threshold_keeps_min_recall_on_val():
    y = np.array([1, 1, 1, 1, 0])
    s = np.array([0.9, 0.8, 0.7, 0.1, 0.5])
    thr = pick_threshold(y, s, 0.75)
    assert thr == 0.7
    assert ((s >= thr) & (y == 1)).sum() / y.sum() >= 0.75


def test_trials_are_reproducible_and_inside_the_space():
    a, b = xgb.sample_trials(10, 20, SPACE), xgb.sample_trials(10, 20, SPACE)
    assert a == b and len(a) == 10
    for t in a:
        assert all(SPACE[k][0] <= v <= SPACE[k][1] for k, v in t.items())
        assert isinstance(t["max_depth"], int)


def test_edge_check_flags_bounds():
    assert xgb.at_edge({"max_depth": 8, "learning_rate": 0.06}, SPACE) == ["max_depth"]


def test_tune_refuses_test_rows():
    with pytest.raises(ValueError):
        xgb.tune(pd.DataFrame({"split": ["train", "val", "test"]}), "M")


def toy(n: int = 400, seed: int = 0):
    rng = np.random.default_rng(seed)
    x = pd.DataFrame({"a": rng.normal(size=n), "b": rng.normal(size=n)})
    y = pd.Series((x.a + rng.normal(scale=0.5, size=n) > 0.8).astype(int))
    return x[:300], y[:300], x[300:], y[300:]


def test_same_seed_gives_identical_scores_and_seeds_differ():
    xtr, ytr, xva, yva = toy()
    params = {"max_depth": 4, "learning_rate": 0.1, "min_child_weight": 1, "subsample": 0.7, "colsample_bytree": 0.8}
    s1 = xgb.fit(xtr, ytr, xva, yva, params, 54).predict_proba(xva)[:, 1]
    s2 = xgb.fit(xtr, ytr, xva, yva, params, 54).predict_proba(xva)[:, 1]
    s3 = xgb.fit(xtr, ytr, xva, yva, params, 67).predict_proba(xva)[:, 1]
    assert np.array_equal(s1, s2)
    assert not np.array_equal(s1, s3)
