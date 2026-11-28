from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

ML_ROOT = Path(__file__).resolve().parents[1]
if str(ML_ROOT) not in sys.path:
    sys.path.insert(0, str(ML_ROOT))

from eval.metrics import evaluate, success_check


def worked_example():
    y_true = np.array([1] * 100 + [0] * 900)
    y_pred = np.array([1] * 95 + [0] * 5 + [1] * 540 + [0] * 360)
    return y_true, y_pred


def test_worked_example_matches_step_1_2():
    m = evaluate(*worked_example())
    assert (m["tp"], m["fn"], m["fp"], m["tn"]) == (95, 5, 540, 360)
    assert m["precision"] == pytest.approx(0.150, abs=5e-4)
    assert m["recall"] == pytest.approx(0.95)
    assert m["f1"] == pytest.approx(0.259, abs=5e-4)
    assert m["fpr"] == pytest.approx(0.60)
    assert m["mcc"] == pytest.approx(0.218, abs=5e-4)
    assert m["pr_auc"] is None


def test_success_check_on_worked_example():
    y_true, y_pred = worked_example()
    s = success_check(evaluate(y_true, y_pred), evaluate(y_true, np.ones_like(y_true)))
    assert s["fpr_reduction"] == pytest.approx(0.40)
    assert s["recall_drop_pp"] == pytest.approx(5.0)
    assert s["passed"] is True


def test_keep_nothing_gives_four_cells_and_zeros():
    y_true = np.array([1, 0, 0, 1, 0])
    m = evaluate(y_true, np.zeros(5, dtype=int))
    assert (m["tp"], m["fp"], m["tn"], m["fn"]) == (0, 0, 3, 2)
    assert m["recall"] == m["precision"] == m["f1"] == m["fpr"] == m["mcc"] == 0.0


def test_keep_everything_is_b1():
    y_true = np.array([1, 0, 0, 1, 0])
    m = evaluate(y_true, np.ones(5, dtype=int), np.ones(5))
    assert (m["recall"], m["fpr"], m["mcc"]) == (1.0, 1.0, 0.0)
    assert m["precision"] == pytest.approx(0.4)
    assert m["pr_auc"] == pytest.approx(0.4)


@pytest.mark.parametrize("label", [0, 1])
def test_all_labels_one_class(label):
    y_true = np.full(4, label)
    m = evaluate(y_true, np.array([1, 0, 1, 0]))
    assert m["tp"] + m["fp"] + m["tn"] + m["fn"] == 4
    assert m["mcc"] == 0.0


def test_success_fails_when_recall_drops_too_far():
    y_true, _ = worked_example()
    y_pred = np.array([1] * 90 + [0] * 10 + [1] * 450 + [0] * 450)
    s = success_check(evaluate(y_true, y_pred), evaluate(y_true, np.ones_like(y_true)))
    assert s["recall_drop_pp"] == pytest.approx(10.0)
    assert s["passed"] is False
