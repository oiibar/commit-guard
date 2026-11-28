from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "baselines", ML_ROOT / "features"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import rules
import utils
from eval.metrics import evaluate

INPUTS = utils.ml_path("data", "processed", "inputs_V0.parquet")
EXPECTED = {"val": (3590, 270), "test": (3657, 210)}


def test_b1_keeps_everything():
    assert rules.b1(pd.DataFrame({"path": ["a.py", "tests/b.py"]})).tolist() == [1, 1]


@pytest.mark.parametrize("path", ["tests/x.py", "Lib/test/test_ssl.py", "pkg/__tests__/a.js", "src/spec/a.rb",
                                  "e2e/login.ts", "app/testing/util.py", "test_db.py", "src/db_test.go",
                                  "web/a.spec.tsx", "ui/b.test.js", "src/main/FooTest.java", "TESTS/X.PY"])
def test_b2_hides_test_files(path):
    assert rules.b2(pd.DataFrame({"path": [path]})).tolist() == [0]


@pytest.mark.parametrize("path", ["src/app.py", "contest/x.py", "lib/attest.php", "testdata.js", "latest/a.go"])
def test_b2_keeps_other_files(path):
    assert rules.b2(pd.DataFrame({"path": [path]})).tolist() == [1]


@pytest.fixture(scope="module")
def real():
    if not INPUTS.exists():
        pytest.skip("inputs_V0.parquet not built")
    return rules.load(utils.data_dir("interim"), utils.data_dir("processed"))


@pytest.mark.parametrize("split", ["val", "test"])
def test_same_rows_as_inputs_v0(real, split):
    d = real[real.split == split]
    want = pd.read_parquet(INPUTS, columns=["alert_id", "split"])
    assert set(d.alert_id) == set(want.alert_id[want.split == split])
    assert (len(d), int(d.y.sum())) == EXPECTED[split]


@pytest.mark.parametrize("split", ["val", "test"])
def test_b1_sanity_on_real_rows(real, split):
    d = real[real.split == split]
    pred = rules.b1(d)
    m = evaluate(d.y, pred, pred)
    share = d.y.mean()
    assert (m["recall"], m["fpr"], m["mcc"]) == (1.0, 1.0, 0.0)
    assert m["precision"] == pytest.approx(share)
    assert m["pr_auc"] == pytest.approx(share)


def test_score_is_identical_over_seeds(real):
    runs = rules.score(real, [54, 67])
    assert runs[0] == runs[1]
    assert set(runs[0]) == {"B1", "B2"} and set(runs[0]["B2"]) == {"val", "test"}
    assert np.isclose(runs[0]["B1"]["test"]["recall"], 1.0)


def test_b4_keeps_alerts_on_deleted_lines():
    df = pd.DataFrame({"diff": ["@@ -1,3 +1,3 @@\n a\n-b\n+B\n c"] * 3, "start_line": [2, 1, 3], "end_line": [2, 1, 4]})
    assert rules.b4(df).tolist() == [1, 0, 0]


def test_b4_on_real_rows_matches_the_label_rule(real):
    import handmade

    d = handmade.load(utils.data_dir("interim"), utils.data_dir("processed"), ("val",))
    m = evaluate(d.y, rules.b4(d))
    assert m["recall"] == 1.0
