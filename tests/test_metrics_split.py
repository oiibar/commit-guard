import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.ml.baselines.rules import b1_accept_all, b2_ignore_tests
from src.ml.baselines.b3_features import pick_threshold
from src.ml.data.prepare_cvefixes import is_test_path
from src.ml.data.split import check_no_leak, project_split
from src.ml.metrics import evaluate, relative_fpr_reduction


def test_b1_has_recall_and_fpr_one():
    y = np.array([1, 0, 0, 1, 0])
    m = evaluate(y, b1_accept_all(pd.DataFrame(index=range(5))))
    assert m["recall"] == 1.0 and m["fpr"] == 1.0 and m["mcc"] == 0.0


def test_metrics_hand_computed():
    y    = np.array([1, 1, 0, 0, 0, 0])
    pred = np.array([1, 0, 1, 0, 0, 0])
    m = evaluate(y, pred)
    assert (m["tp"], m["fp"], m["tn"], m["fn"]) == (1, 1, 3, 1)
    assert m["recall"] == 0.5 and m["precision"] == 0.5 and m["fpr"] == 0.25


def test_fpr_reduction():
    assert abs(relative_fpr_reduction(0.6) - 0.4) < 1e-9


def test_b2_hides_test_paths():
    df = pd.DataFrame({"is_test_path": [True, False, False]})
    assert list(b2_ignore_tests(df)) == [0, 1, 1]


def test_is_test_path():
    assert is_test_path("tests/test_auth.py")
    assert is_test_path("pkg/test_utils.py")
    assert not is_test_path("app/auth.py")
    assert not is_test_path("app/latest.py")


def test_project_split_has_no_leak_and_is_reproducible():
    df = pd.DataFrame({"repo_url": [f"r{i % 40}" for i in range(1000)]})
    s1, s2 = project_split(df, seed=20), project_split(df, seed=20)
    assert (s1 == s2).all()
    df["split"] = s1
    assert check_no_leak(df)
    share = s1.value_counts(normalize=True)
    assert share["train"] > 0.55 and "val" in share and "test" in share


def test_threshold_keeps_val_recall():
    y = np.array([1, 1, 1, 1, 0, 0, 0, 0])
    p = np.array([.9, .8, .7, .3, .6, .2, .1, .05])
    t = pick_threshold(y, p, 0.05)
    assert ((p >= t) & (y == 1)).sum() == 4  # all real alerts still shown
