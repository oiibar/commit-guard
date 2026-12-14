from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd

ML_ROOT = Path(__file__).resolve().parents[1]
for p in (ML_ROOT, ML_ROOT / "features", ML_ROOT / "tests", ML_ROOT / "baselines"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import handmade
import single_feature
from test_handmade import toy


def test_single_feature_scores_use_train_labels_only():
    df = toy(24).assign(code_lines=np.arange(24) + 10)
    a = single_feature.scores(df)
    flipped = df.copy()
    flipped.loc[flipped.split != "train", "y"] = 1 - flipped.y[flipped.split != "train"]
    b = single_feature.scores(flipped)
    for s in ("val", "test"):
        assert np.array_equal(a["B5-rule"][s], b["B5-rule"][s])
        assert np.array_equal(a["B6-size"][s], -df.code_lines[df.split == s].to_numpy(dtype=float))


def test_serving_features_match_training_features():
    df = toy(24)
    tr = df.split == "train"
    x = handmade.features(df, tr, "M")
    serve = df[~tr].reset_index(drop=True)
    fit = df[tr]
    rr = handmade.rule_rate(fit.rule_id, fit.y, serve.rule_id, handmade.B3["te_smoothing"])
    cats = {c: list(x[c].cat.categories) for c in handmade.CATS}
    xs = handmade.features(serve, pd.Series(False, index=serve.index), "M", rr=rr, cats=cats)
    pd.testing.assert_frame_equal(xs, x[~tr].reset_index(drop=True))
